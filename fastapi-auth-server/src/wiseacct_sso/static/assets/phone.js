// 휴대전화 인증 화면: 남은 시간과 재발송 대기 시간을 1초마다 줄여 보여 준다.
// 서버가 남은 초를 data-phone-expires / data-phone-resend 에 넣는다. 스크립트가 없어도 화면은 동작한다.
(() => {
  const timers = [...document.querySelectorAll("[data-phone-expires]")];
  const resends = [...document.querySelectorAll("[data-phone-resend]")];
  if (!timers.length && !resends.length) return;
  const start = Date.now();
  const clock = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  const left = (value) => Math.max(0, Number(value) - Math.floor((Date.now() - start) / 1000));
  for (const button of resends) button.dataset.label = button.textContent;
  const tick = () => {
    for (const timer of timers) {
      const s = left(timer.dataset.phoneExpires);
      timer.textContent = s ? `${clock(s)} 남음` : "시간이 지났습니다. 다시 받아 주세요";
      timer.classList.toggle("expired", !s);
    }
    for (const button of resends) {
      const s = left(button.dataset.phoneResend);
      button.disabled = s > 0;
      button.textContent = s ? `${button.dataset.label} (${clock(s)} 뒤)` : button.dataset.label;
    }
  };
  tick();
  const id = setInterval(() => {
    tick();
    const done = timers.every((t) => !left(t.dataset.phoneExpires))
      && resends.every((b) => !left(b.dataset.phoneResend));
    if (done) clearInterval(id);
  }, 1000);
})();
