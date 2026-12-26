(function () {
  var list = document.querySelector("ul.lamps");
  if (!list || list.querySelectorAll("li.lamp-row").length < 2) {
    return;
  }
  var csrfField = document.querySelector('input[name="csrf"]');
  var csrf = csrfField ? csrfField.value : "";
  var drag = null;

  function rows() {
    return Array.prototype.slice.call(list.querySelectorAll("li.lamp-row"));
  }

  function names() {
    return rows().map(function (row) {
      return row.getAttribute("data-schedule") || "";
    }).filter(Boolean);
  }

  function sameOrder(a, b) {
    if (a.length !== b.length) {
      return false;
    }
    for (var i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }

  function rowAt(x, y) {
    var found = null;
    rows().forEach(function (row) {
      var box = row.getBoundingClientRect();
      if (x >= box.left && x <= box.right && y >= box.top && y <= box.bottom) {
        found = row;
      }
    });
    return found;
  }

  function place(over, x) {
    if (!drag || !over || over === drag.row) {
      return;
    }
    var box = over.getBoundingClientRect();
    if (x < box.left + box.width / 2) {
      list.insertBefore(drag.row, over);
    } else {
      list.insertBefore(drag.row, over.nextSibling);
    }
  }

  function restore(order) {
    order.forEach(function (row) {
      list.appendChild(row);
    });
  }

  function save(before) {
    var after = names();
    if (sameOrder(before, after)) {
      return;
    }
    var body = new URLSearchParams();
    body.set("csrf", csrf);
    body.set("next", "/");
    after.forEach(function (name) {
      body.append("order", name);
    });
    fetch("/targets/order", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
      credentials: "same-origin"
    }).then(function (res) {
      if (!res.ok && !res.redirected) {
        window.location.reload();
      }
    }).catch(function () {
      window.location.reload();
    });
  }

  function beginDrag() {
    if (!drag || drag.moved) {
      return;
    }
    drag.moved = true;
    drag.row.classList.add("lamp-dragging");
    list.classList.add("lamps-reordering");
    try {
      drag.row.setPointerCapture(drag.id);
    } catch (err) {}
  }

  function stopDrag(commit) {
    if (!drag) {
      return;
    }
    var current = drag;
    drag = null;
    current.row.classList.remove("lamp-dragging");
    list.classList.remove("lamps-reordering");
    if (current.hold) {
      clearTimeout(current.hold);
    }
    if (!current.moved) {
      return;
    }
    current.row.setAttribute("data-dragged", "1");
    if (commit) {
      save(current.names);
    } else {
      restore(current.rows);
    }
  }

  list.addEventListener("pointerdown", function (event) {
    if (event.button !== 0) {
      return;
    }
    if (event.target.closest("form.disable-check")) {
      return;
    }
    var row = event.target.closest("li.lamp-row");
    if (!row || !list.contains(row)) {
      return;
    }
    drag = {
      row: row,
      id: event.pointerId,
      x: event.clientX,
      y: event.clientY,
      moved: false,
      names: names(),
      rows: rows(),
      hold: null,
      touch: event.pointerType === "touch"
    };
    if (drag.touch) {
      drag.hold = setTimeout(beginDrag, 220);
    }
  });

  list.addEventListener("pointermove", function (event) {
    if (!drag || event.pointerId !== drag.id) {
      return;
    }
    var dx = event.clientX - drag.x;
    var dy = event.clientY - drag.y;
    if (!drag.moved) {
      if (drag.touch) {
        if ((dx * dx) + (dy * dy) > 64) {
          stopDrag(false);
        }
        return;
      }
      if ((dx * dx) + (dy * dy) < 36) {
        return;
      }
      beginDrag();
    }
    event.preventDefault();
    place(rowAt(event.clientX, event.clientY), event.clientX);
  });

  list.addEventListener("pointerup", function (event) {
    if (!drag || event.pointerId !== drag.id) {
      return;
    }
    stopDrag(true);
  });
  list.addEventListener("pointercancel", function (event) {
    if (!drag || event.pointerId !== drag.id) {
      return;
    }
    stopDrag(false);
  });

  list.addEventListener("click", function (event) {
    var row = event.target.closest("li.lamp-row");
    if (!row || row.getAttribute("data-dragged") !== "1") {
      return;
    }
    row.removeAttribute("data-dragged");
    event.preventDefault();
    event.stopPropagation();
  }, true);
})();

(function () {
  var list = document.getElementById("home-target-graphs");
  if (!list || list.querySelectorAll("section.graph[data-graph]").length < 2) {
    return;
  }
  var csrfField = document.querySelector('input[name="csrf"]');
  var csrf = csrfField ? csrfField.value : "";
  var drag = null;

  function rows() {
    return Array.prototype.slice.call(list.querySelectorAll("section.graph[data-graph]"));
  }

  function names() {
    return rows().map(function (row) {
      return row.getAttribute("data-graph") || "";
    }).filter(Boolean);
  }

  function sameOrder(a, b) {
    if (a.length !== b.length) {
      return false;
    }
    for (var i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }

  function rowAt(x, y) {
    var found = null;
    rows().forEach(function (row) {
      var box = row.getBoundingClientRect();
      if (x >= box.left && x <= box.right && y >= box.top && y <= box.bottom) {
        found = row;
      }
    });
    return found;
  }

  function place(over, y) {
    if (!drag || !over || over === drag.row) {
      return;
    }
    var box = over.getBoundingClientRect();
    if (y < box.top + box.height / 2) {
      list.insertBefore(drag.row, over);
    } else {
      list.insertBefore(drag.row, over.nextSibling);
    }
  }

  function restore(order) {
    order.forEach(function (row) {
      list.appendChild(row);
    });
  }

  function save(before) {
    var after = names();
    if (sameOrder(before, after)) {
      return;
    }
    var body = new URLSearchParams();
    body.set("csrf", csrf);
    body.set("next", "/");
    after.forEach(function (name) {
      body.append("order", name);
    });
    fetch("/home-graphs/order", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
      credentials: "same-origin"
    }).then(function (res) {
      if (!res.ok && !res.redirected) {
        window.location.reload();
      }
    }).catch(function () {
      window.location.reload();
    });
  }

  function beginDrag() {
    if (!drag || drag.moved) {
      return;
    }
    drag.moved = true;
    drag.row.classList.add("graph-dragging");
    list.classList.add("graphs-reordering");
    if (window.getSelection) {
      window.getSelection().removeAllRanges();
    }
    try {
      drag.row.setPointerCapture(drag.id);
    } catch (err) {}
  }

  function stopDrag(commit) {
    if (!drag) {
      return;
    }
    var current = drag;
    drag = null;
    current.row.classList.remove("graph-dragging");
    list.classList.remove("graphs-reordering");
    if (current.hold) {
      clearTimeout(current.hold);
    }
    if (!current.moved) {
      return;
    }
    current.row.setAttribute("data-dragged", "1");
    if (commit) {
      save(current.names);
    } else {
      restore(current.rows);
    }
  }

  function ignoreDrag(target) {
    return !!(target.closest("form, nav.ranges, .chart, .drawing, ul.series, input, button, label"));
  }

  list.addEventListener("pointerdown", function (event) {
    if (event.button !== 0) {
      return;
    }
    if (ignoreDrag(event.target)) {
      return;
    }
    var row = event.target.closest("section.graph[data-graph]");
    if (!row || !list.contains(row)) {
      return;
    }
    drag = {
      row: row,
      id: event.pointerId,
      x: event.clientX,
      y: event.clientY,
      moved: false,
      names: names(),
      rows: rows(),
      hold: null,
      touch: event.pointerType === "touch"
    };
    if (drag.touch) {
      drag.hold = setTimeout(beginDrag, 220);
    }
  });

  list.addEventListener("pointermove", function (event) {
    if (!drag || event.pointerId !== drag.id) {
      return;
    }
    var dx = event.clientX - drag.x;
    var dy = event.clientY - drag.y;
    if (!drag.moved) {
      if (drag.touch) {
        if ((dx * dx) + (dy * dy) > 64) {
          stopDrag(false);
        }
        return;
      }
      if ((dx * dx) + (dy * dy) < 36) {
        return;
      }
      beginDrag();
    }
    event.preventDefault();
    place(rowAt(event.clientX, event.clientY), event.clientY);
  });

  list.addEventListener("pointerup", function (event) {
    if (!drag || event.pointerId !== drag.id) {
      return;
    }
    stopDrag(true);
  });
  list.addEventListener("pointercancel", function (event) {
    if (!drag || event.pointerId !== drag.id) {
      return;
    }
    stopDrag(false);
  });

  list.addEventListener("click", function (event) {
    var row = event.target.closest("section.graph[data-graph]");
    if (!row || row.getAttribute("data-dragged") !== "1") {
      return;
    }
    row.removeAttribute("data-dragged");
    event.preventDefault();
    event.stopPropagation();
  }, true);
})();
