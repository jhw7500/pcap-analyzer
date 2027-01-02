/* 재시도율의 분모와 판정 경계 — 화면 코드는 모두 여기서 받아 쓴다.
   새 결과는 overview.retry_policy에 적힌 기준(한 장치 앞으로 보낸 데이터 프레임)을 쓰고,
   그 키가 없는 예전 결과는 전체 프레임을 분모로 쓰던 때의 값과 색 그대로 보여준다. */
(function (root) {
    function create(data) {
        const policy = ((data || {}).overview || {}).retry_policy || null;
        const warn = policy ? policy.warn_pct : 10;
        const danger = policy ? policy.danger_pct : 20;
        const high = policy ? policy.danger_pct : 15;   // 예전 장치 상세의 빨간 글씨 경계
        const base = p => p.retry_base ?? p.total ?? p.frames ?? 0;
        return {
            base,
            pct: p => (base(p) ? p.retry / base(p) * 100 : 0),
            countText: p => `retry ${(p.retry || 0).toLocaleString()}/${base(p).toLocaleString()} (${p.retry_pct || 0}%)`,
            level: v => (v > danger ? 'danger' : v > warn ? 'warn' : 'good'),
            isHigh: v => v > high,
            peakPct: policy ? policy.warn_pct : 10,
            basisText: policy
                ? '한 장치 앞으로 보낸 데이터 프레임 중 재전송된 비율'
                : '전체 프레임(ACK·Beacon 포함) 중 재전송된 비율 — 이전 방식으로 분석한 결과',
        };
    }
    const api = { create };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    else root.RetryRate = api;
})(typeof window === 'undefined' ? globalThis : window);
