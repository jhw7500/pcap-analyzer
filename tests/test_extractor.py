"""tshark 명령어 생성 + TSV 파싱 테스트."""
from analyzer.core.extractor import build_tshark_cmd, parse_tsv_line, detect_tshark_version


class TestBuildTsharkCmd:
    def test_basic(self):
        cmd = build_tshark_cmd("/tmp/test.pcap")
        assert cmd[0] == "tshark"
        assert "-r" in cmd
        assert "/tmp/test.pcap" in cmd
        assert "-T" in cmd
        assert "fields" in cmd

    def test_with_wpa(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", wpa_passphrase="pass", ssid="net")
        joined = " ".join(cmd)
        assert "wlan.enable_decryption" in joined
        assert "pass:net" in joined

    def test_wpa_key_is_written_so_tshark_reads_the_same_characters(self):
        """tshark는 이 자리의 %를 해석하고 :에서 암호와 SSID를 나눈다."""
        cmd = build_tshark_cmd("/tmp/t.pcap", wpa_passphrase="pa:ss%3a", ssid="my:n%t")
        assert 'uat:80211_keys:"wpa-pwd","pa%3ass%253a:my%3an%25t"' in cmd

    def test_without_wpa_no_decryption(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", wpa_passphrase="", ssid="net")
        joined = " ".join(cmd)
        assert "wlan.enable_decryption" not in joined

    def test_mac_filter(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", mac_filter="aa:bb:cc:dd:ee:ff")
        joined = " ".join(cmd)
        assert "wlan.addr == aa:bb:cc:dd:ee:ff" in joined

    def test_ip_filter(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", ip_filter="192.168.1.1")
        joined = " ".join(cmd)
        assert "ip.addr == 192.168.1.1" in joined

    def test_time_filter(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", time_start="2026-01-01", time_end="2026-01-02")
        joined = " ".join(cmd)
        assert "frame.time >=" in joined
        assert "frame.time <" in joined

    def test_multi_mac_filter(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", mac_filter="aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02")
        joined = " ".join(cmd)
        assert "||" in joined

    def test_custom_tshark_path(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", tshark_path="/opt/wireshark/bin/tshark")
        assert cmd[0] == "/opt/wireshark/bin/tshark"

    def test_empty_tshark_path_fallback(self):
        cmd = build_tshark_cmd("/tmp/t.pcap", tshark_path="")
        assert cmd[0] == "tshark"

    def test_default_tshark_path(self):
        cmd = build_tshark_cmd("/tmp/t.pcap")
        assert cmd[0] == "tshark"


class TestDetectTsharkVersion:
    def test_real_tshark_returns_version(self):
        # tshark가 시스템에 있으면 실제 버전 추출, 없으면 unknown
        import shutil
        info = detect_tshark_version(shutil.which("tshark") or "tshark")
        assert "version" in info
        assert "path" in info
        assert "raw" in info

    def test_nonexistent_path_returns_unknown(self):
        info = detect_tshark_version("/nonexistent/tshark/bin")
        assert info["version"] == "unknown"
        assert info["raw"] == ""

    def test_empty_path_fallback(self):
        # 빈 문자열이면 "tshark"로 fallback
        info = detect_tshark_version("")
        # 시스템에 tshark가 있으면 감지 성공, 없으면 unknown
        assert isinstance(info["version"], str)
        assert info["path"] == ""


class TestParseTsvLine:
    def test_valid_line(self):
        # 20 fields: number, epoch, timestamp, retry, subtype, protocol, length,
        # mcs, rssi, ta, ra, bssid, ip_src, ip_dst, icmp_type, arp_opcode,
        # tcp_len, tcp_flags, seq, icmp_seq
        fields = [
            "1", "1000.123", "Jan 1 00:00:00.123", "0", "0x0028", "802.11",
            "100", "7", "-60", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02",
            "aa:bb:cc:dd:ee:03", "", "", "", "", "", "", "10", ""
        ]
        line = "\t".join(fields)
        frame = parse_tsv_line(line)
        assert frame is not None
        assert frame.number == 1
        assert frame.epoch == 1000.123
        assert frame.retry is False
        assert frame.subtype == "40"  # 0x28 = 40
        assert frame.length == 100

    def test_retry_true(self):
        fields = ["1", "1000.0", "ts", "1", "40", "802.11", "100",
                  "", "", "", "", "", "", "", "", "", "", "", "", ""]
        frame = parse_tsv_line("\t".join(fields))
        assert frame is not None
        assert frame.retry is True

    def test_short_line_rejected(self):
        assert parse_tsv_line("1\t2\t3") is None

    def test_empty_line(self):
        assert parse_tsv_line("") is None

    def test_missing_fields_padded(self):
        # 7 fields minimum — rest should be padded
        fields = ["1", "1000.0", "ts", "0", "40", "802.11", "100"]
        frame = parse_tsv_line("\t".join(fields))
        assert frame is not None
        assert frame.ta == ""
        assert frame.ip_src == ""

    def test_all_eight_debug_fields_populated(self):
        # 27 fields incl. wlan.fixed.reason_code at cols[26].
        # 디버그 뷰 frame_row의 8개 핵심 필드가 모두 채워지는지 확인:
        # number, timestamp, subtype, retry, mcs, rssi, reason_code, seq
        fields = [
            "42",                 # 0 frame.number
            "1000.5",             # 1 frame.time_epoch
            "Jan 1 00:00:00.500", # 2 frame.time
            "1",                  # 3 wlan.fc.retry
            "0x000c",             # 4 wlan.fc.type_subtype (DeAuth = 12)
            "802.11",             # 5 _ws.col.Protocol
            "120",                # 6 frame.len
            "7",                  # 7 radiotap.mcs.index
            "-55",                # 8 radiotap.dbm_antsignal
            "aa:bb:cc:dd:ee:01",  # 9 wlan.ta
            "aa:bb:cc:dd:ee:02",  # 10 wlan.ra
            "aa:bb:cc:dd:ee:03",  # 11 wlan.bssid
            "", "",               # 12-13 ip.src/dst
            "", "",               # 14-15 icmp.type/arp.opcode
            "", "",               # 16-17 tcp.len/flags
            "1234",               # 18 wlan.seq
            "",                   # 19 icmp.seq
            "", "", "", "",       # 20-23 wlan_radio MCS variants / HE
            "", "",               # 24-25 data_rate / icmp.ident
            "7",                  # 26 wlan.fixed.reason_code
        ]
        frame = parse_tsv_line("\t".join(fields))
        assert frame is not None
        assert frame.number == 42
        assert frame.timestamp == "Jan 1 00:00:00.500"
        assert frame.subtype == "12"  # 0x000c = 12
        assert frame.retry is True
        assert frame.mcs == "7"
        assert frame.rssi == "-55"
        assert frame.reason_code == "7"
        assert frame.seq == "1234"

    def test_parse_tsv_line_tsf_column(self):
        """cols[30] = wlan.fixed.timestamp → Frame.tsf. 없으면 빈 문자열."""
        cols = ["7", "1000.5", "2026-01-01 00:00:00", "0", "8", "802.11", "100"] + [""] * 23 + ["9893376059"]
        frame = parse_tsv_line("\t".join(cols))
        assert frame is not None
        assert frame.tsf == "9893376059"

    def test_parse_tsv_line_tsf_absent_backward_compat(self):
        """cols[30] 없어도 backward compatible — frame.tsf는 빈 문자열."""
        cols = ["7", "1000.5", "2026-01-01 00:00:00", "0", "8", "802.11", "100"] + [""] * 23
        frame = parse_tsv_line("\t".join(cols))
        assert frame is not None
        assert frame.tsf == ""

    def test_tshark_fields_contains_tsf_last(self):
        """TSHARK_FIELDS[30]이 wlan.fixed.timestamp — 뒤에 NSS 필드가 붙어도 고정."""
        from analyzer.core.extractor import TSHARK_FIELDS
        assert TSHARK_FIELDS[30] == "wlan.fixed.timestamp"

    def test_tshark_fields_nss_columns(self):
        """NSS 필드는 기존 컬럼 인덱스를 밀지 않도록 뒤에 붙는다."""
        from analyzer.core.extractor import TSHARK_FIELDS
        assert TSHARK_FIELDS[31] == "wlan_radio.11ac.nss"
        assert TSHARK_FIELDS[32] == "radiotap.he.data_6.nsts"
        assert TSHARK_FIELDS[33] == "wlan_radio.11be.nsts"

    def test_ip_proto_column_keeps_packet_order(self):
        """ip.proto는 맨 뒤에 붙고, 묶인 패킷의 순서를 쉼표 그대로 보존한다."""
        from analyzer.core.extractor import TSHARK_FIELDS
        assert TSHARK_FIELDS[34] == "ip.proto"
        cols = ["1", "1000.0", "ts", "0", "40", "ICMP", "100"] + [""] * 27 + ["6,1"]
        frame = parse_tsv_line("\t".join(cols))
        assert frame is not None
        assert frame.ip_proto == "6,1"

    @staticmethod
    def _cols(**idx):
        """34컬럼 TSV 한 줄 — idx로 개별 컬럼만 지정."""
        cols = ["1", "1000.0", "ts", "0", "40", "802.11", "100"] + [""] * 27
        for i, v in idx.items():
            cols[int(i[1:])] = v  # "c21" → 21
        return "\t".join(cols)

    def test_parse_tsv_line_nss_vht(self):
        """VHT 프레임은 cols[31](wlan_radio.11ac.nss)에서 NSS를 읽는다."""
        frame = parse_tsv_line(self._cols(c21="5", c31="2"))
        assert frame is not None
        assert frame.mcs_phy == "VHT" and frame.mcs == "5"
        assert frame.nss == "2" and frame.nss_int == 2

    def test_parse_tsv_line_nss_he_hex(self):
        """HE 프레임은 cols[32](radiotap.he.data_6.nsts) — hex 값."""
        frame = parse_tsv_line(self._cols(c23="0x0007", c32="0x0002"))
        assert frame is not None
        assert frame.mcs_phy == "HE"
        assert frame.nss == "0x0002" and frame.nss_int == 2

    def test_parse_tsv_line_nss_eht(self):
        """EHT 프레임은 cols[33](wlan_radio.11be.nsts)."""
        frame = parse_tsv_line(self._cols(c22="3", c33="4"))
        assert frame is not None
        assert frame.mcs_phy == "EHT"
        assert frame.nss == "4" and frame.nss_int == 4

    def test_parse_tsv_line_nss_not_crossed_between_phys(self):
        """다른 PHY 컬럼의 NSS를 섞어 읽지 않는다 — HE 프레임에 11ac.nss가 남아 있어도 무시."""
        frame = parse_tsv_line(self._cols(c23="0x0007", c31="8", c32="0x0001"))
        assert frame is not None
        assert frame.mcs_phy == "HE" and frame.nss == "0x0001"

    def test_parse_tsv_line_nss_ht_derived_without_field(self):
        """HT는 NSS 컬럼이 없다 — MCS에서 파생되어야 한다."""
        frame = parse_tsv_line(self._cols(c7="10"))
        assert frame is not None
        assert frame.mcs_phy == "HT" and frame.nss == ""
        assert frame.nss_int == 2

    def test_parse_tsv_line_nss_absent_backward_compat(self):
        """NSS 컬럼 없는 짧은 줄(구버전 tshark 미지원 포함)도 그대로 파싱된다."""
        cols = ["1", "1000.0", "ts", "0", "40", "802.11", "100"] + [""] * 15
        cols[21] = "5"  # wlan_radio.11ac.mcs까지만 있고 NSS 컬럼은 없는 줄
        frame = parse_tsv_line("\t".join(cols))
        assert frame is not None
        assert frame.mcs_phy == "VHT"
        assert frame.nss == "" and frame.nss_int is None
