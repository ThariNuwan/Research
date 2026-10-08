(function () {
  "use strict";
  // Filtering only. Every row and every explanation is already in the page, so the
  // dashboard reads and prints correctly with this script removed.
  var rows = Array.prototype.slice.call(document.querySelectorAll("details.res.ranked"));
  var buttons = Array.prototype.slice.call(document.querySelectorAll("button[data-filter]"));
  var search = document.getElementById("search");
  var hideLow = document.getElementById("hide-low");
  var shown = document.getElementById("shown");
  var state = { band: "all", text: "", hideLow: false };

  function apply() {
    var visible = 0;
    rows.forEach(function (row) {
      var keep =
        (state.band === "all" || row.getAttribute("data-band") === state.band) &&
        (!state.hideLow || row.getAttribute("data-low") !== "1") &&
        (!state.text || row.getAttribute("data-text").indexOf(state.text) !== -1);
      row.hidden = !keep;
      if (keep) { visible += 1; }
    });
    if (shown) { shown.textContent = String(visible); }
  }

  buttons.forEach(function (button) {
    button.addEventListener("click", function () {
      state.band = button.getAttribute("data-filter");
      buttons.forEach(function (other) {
        other.setAttribute("aria-pressed", other === button ? "true" : "false");
      });
      apply();
    });
  });
  if (search) {
    search.addEventListener("input", function () {
      state.text = search.value.trim().toLowerCase();
      apply();
    });
  }
  if (hideLow) {
    hideLow.addEventListener("change", function () {
      state.hideLow = hideLow.checked;
      apply();
    });
  }
  function setAll(open) {
    rows.forEach(function (row) { if (!row.hidden) { row.open = open; } });
  }
  var expand = document.getElementById("expand");
  var collapse = document.getElementById("collapse");
  if (expand) { expand.addEventListener("click", function () { setAll(true); }); }
  if (collapse) { collapse.addEventListener("click", function () { setAll(false); }); }
  apply();
})();
