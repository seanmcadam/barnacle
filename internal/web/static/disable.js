document.querySelectorAll("form.disable-check").forEach(function (form) {
  var box = form.querySelector('input[type="checkbox"]');
  var btn = form.querySelector('button[type="submit"]');
  if (btn) {
    btn.hidden = true;
  }
  if (!box) {
    return;
  }
  box.addEventListener("change", function () {
    form.submit();
  });
});
