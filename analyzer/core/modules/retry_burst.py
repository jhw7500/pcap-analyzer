"""3. Retry Burst 탐지 + 직후 제어트래픽 지연 분석"""
from typing import List, Dict
from ..models import Frame, AnalysisSection


def analyze(frames: List[Frame], roles: Dict, index=None) -> AnalysisSection:
    lines = []
    # ACK·Beacon이 사이에 저장돼 있어도 같은 연속으로 센다. 방송 ARP도 뒤따르는
    # 제어 트래픽이므로 방송 데이터는 남긴다.
    frames = [f for f in frames if f.is_data_type]
    lines.append("연속 3+개 retry burst 후 첫 non-retry 제어 프레임까지 시간:")
    lines.append("")

    burst_events = []
    bursts = 0
    retry_count = 0
    burst_start_epoch = 0.0
    burst_end_epoch = 0.0
    burst_end = 0
    burst_start_fnum = 0

    for i, f in enumerate(frames):
        if not f.is_unicast_data:
            continue
        if f.retry:
            if retry_count == 0:
                burst_start_epoch = f.epoch
                burst_start_fnum = f.number
            retry_count += 1
            burst_end_epoch = f.epoch
            burst_end = i
        else:
            if retry_count >= 3:
                bursts += 1
                for ff in frames[burst_end + 1:burst_end + 51]:
                    if ff.retry:
                        continue
                    if ff.is_control_traffic:
                        delay_ms = (ff.epoch - burst_end_epoch) * 1000
                        detail = "ARP" if ff.is_arp else ("ICMP" if ff.icmp_type else "TCP ACK")
                        burst_events.append({
                            "burst_len": retry_count,
                            "dur_ms": (burst_end_epoch - burst_start_epoch) * 1000,
                            "delay_ms": delay_ms,
                            "ctrl_detail": detail,
                            "ctrl_fnum": ff.number,
                            "ctrl_retry": ff.retry,
                            "burst_start_fnum": burst_start_fnum,
                        })
                        break
            retry_count = 0

    if retry_count >= 3:  # 캡처가 burst 도중에 끝났다
        bursts += 1

    if not burst_events:
        if bursts:
            text = (f"Retry burst {bursts}건 — 바로 뒤에 ARP/ICMP/TCP ACK가 없어 "
                    "제어트래픽 지연은 측정 불가")
            summary = f"burst {bursts}건, 지연 측정 불가"
        elif not any(f.is_unicast_data for f in frames):
            text, summary = "Retry burst 측정 불가 — 데이터 프레임 없음", "burst 측정 불가"
        else:
            text, summary = "Retry burst 없음", "burst 없음"
        return AnalysisSection(title="3. Retry Burst 분석", lines=[text], summary=summary)

    lines.append(f"{'#':>3} | {'Burst':>5} | {'Duration':>8} | {'Delay':>8} | {'Type':>8} | {'근거 Frame':>16}")
    lines.append("-" * 68)
    for i, ev in enumerate(burst_events[:30]):
        lines.append(
            f"{i+1:>3} | {ev['burst_len']:>5} | {ev['dur_ms']:>6.1f}ms | "
            f"{ev['delay_ms']:>6.2f}ms | {ev['ctrl_detail']:>8} | "
            f"#{ev['burst_start_fnum']}~#{ev['ctrl_fnum']}"
        )

    delays = [ev["delay_ms"] for ev in burst_events]
    lines.append(f"\n총 burst: {len(burst_events)}건")
    lines.append(f"제어트래픽 지연: min={min(delays):.2f}ms, max={max(delays):.2f}ms, avg={sum(delays)/len(delays):.2f}ms")
    ctrl_retry = sum(1 for ev in burst_events if ev["ctrl_retry"])
    lines.append(f"제어트래픽이 retry: {ctrl_retry}/{len(burst_events)} ({ctrl_retry*100.0/len(burst_events):.1f}%)")

    summary = f"burst {len(burst_events)}건, 지연 avg {sum(delays)/len(delays):.1f}ms"
    return AnalysisSection(title="3. Retry Burst 분석", lines=lines, summary=summary)
