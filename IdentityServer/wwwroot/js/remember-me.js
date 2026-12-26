// the sign-in with Google or Discord follows the checkbox of the form, too
(() => {
  const box = document.getElementById('RememberMe');
  if (!box) return;
  const apply = () => document.querySelectorAll('[data-external-sign-in]').forEach(link => {
    const url = new URL(link.href);
    url.searchParams.set('rememberMe', box.checked);
    link.href = url;
  });
  box.addEventListener('change', apply);
  apply();
})();
