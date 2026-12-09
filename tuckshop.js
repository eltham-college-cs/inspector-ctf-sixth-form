/* A deliberately naive, offline mock SQL engine for the Little Bobby Tables mission.
   It parses only the tiny subset needed to teach string-concatenation injection and UNION SELECT.
   No real database, no network. */
(function () {
  "use strict";
  var products = [[1, "Flapjack", "snacks", 1.2, 1], [2, "Apple juice", "drinks", 0.9, 1], [3, "Cheese toastie", "hot food", 2.4, 1], [4, "Hot chocolate", "drinks", 1.5, 1], [5, "Fruit pot", "snacks", 1.1, 1], [6, "Veggie wrap", "hot food", 2.8, 1], [7, "Staff-only espresso", "internal", 0.0, 0], [8, "Summer menu (draft)", "internal", 0.0, 0]];              // [id, name, category, price, released]
  var master = [["table", "products", "CREATE TABLE products (id, name, category, price, released)"], ["table", "staff_pins", "CREATE TABLE staff_pins (username, pin, note)"]];                  // sqlite_master rows [type, name, sql]
  function unpack(s) { var b = atob(s), o = ""; for (var i = 0; i < b.length; i++) o += String.fromCharCode(b.charCodeAt(i) ^ 37); return JSON.parse(o); }
  var staff = unpack("XgdGSklWBx8FfgdQVkBXS0RIQAcJBQdVTEsHCQUHS0pRQAd4CQUHV0pSVgcfBX5+B0gLSk5KV0oHCQUHER0XFAcJBQdRTElJBRcHeAkFfgdNSktAXFVKUXpQVkBXBwkFBxUVFRUHCQUHYWBmanwFZGZmanBrcQVmfGdgd15RTUxWekpLQHpMVnpEek1KS0BcUUpOQEtYB3gJBX4HR1BXVkRXBwkFBxwWFRAHCQUHSlNAV1dMQUAFVU1XRFZABWZ8Z2B3XlVEV0RIQFFAV0xWQHpcSlBXelRQQFdMQFZYB3gJBX4HVgtJTEtBVFNMVlEHCQUHFBQSEgcJBQdRTElJBRQHeHhY");         // { cols:[...], rows:[[...]] }

  function esc(s) { return String(s).replace(/[&<>]/g, function (m) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;" }[m]; }); }
  function tableHTML(cols, rows) {
    if (!rows.length) return '<p class="muted">0 rows.</p>';
    return '<table><tr>' + cols.map(function (c) { return "<th>" + esc(c) + "</th>"; }).join("") +
      "</tr>" + rows.map(function (r) { return "<tr>" + r.map(function (v) { return "<td>" + esc(v) + "</td>"; }).join("") + "</tr>"; }).join("") + "</table>";
  }

  // Base query: the developer glues the search term straight into the string.
  function buildQuery(term) {
    return "SELECT id, name, price FROM products WHERE released = 1 AND name LIKE '%" + term + "%'";
  }

  function run(sql) {
    var low = sql.toLowerCase();
    // very small, forgiving interpreter
    var out = [];
    // UNION SELECT: return the second select from products/staff/sqlite_master
    var u = low.indexOf("union select");
    if (u >= 0) {
      var sel = sql.slice(u + "union select".length);
      sel = sel.replace(/--.*$/s, "").replace(/;.*$/s, "").trim();
      var fromM = /from\s+([a-z_]+)/i.exec(sel);
      var src = fromM ? fromM[1].toLowerCase() : "";
      var exprs = sel.replace(/\s+from[\s\S]*$/i, "").split(",").map(function (s) { return s.trim(); });
      var base = src === "staff_pins" ? staff.rows : src === "sqlite_master" ? master : products;
      var cols = src === "staff_pins" ? staff.cols : src === "sqlite_master" ? ["type", "name", "sql"] : ["id", "name", "category", "price", "released"];
      var rows = base.map(function (row) {
        return exprs.map(function (e) {
          var m = /^['"](.*)['"]$/.exec(e); if (m) return m[1];           // literal
          if (/^\d+$/.test(e)) return e;                                   // number
          var ci = cols.indexOf(e.toLowerCase());
          return ci >= 0 ? row[ci] : (e === "*" ? row.join(" | ") : "");
        });
      });
      // the left side of the UNION (products matching the term) is usually empty for an injected quote
      return { cols: ["id", "name", "price"], rows: rows, note: "UNION returned " + rows.length + " row(s) from " + (src || "?") + "." };
    }
    // plain (possibly tautological) product search
    var always = /or\s+'?1'?\s*=\s*'?1/i.test(sql) || /or\s+1\s*=\s*1/i.test(sql);
    var termM = /name like '%(.*?)%'/i.exec(sql.replace(/--.*$/s, ""));
    var term = termM ? termM[1].toLowerCase() : null;
    var rows = products.filter(function (p) {
      if (always) return true;
      if (term === null) return false;
      return p[4] === 1 && p[1].toLowerCase().indexOf(term) >= 0;
    }).map(function (p) { return [p[0], p[1], "£" + p[3].toFixed(2)]; });
    return { cols: ["id", "name", "price"], rows: rows, note: rows.length + " row(s)." };
  }

  var form = document.getElementById("q");
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var term = document.getElementById("term").value;
    var sql = buildQuery(term);
    document.getElementById("sql").textContent = sql;
    var res = document.getElementById("res");
    // naive "syntax" check so a lone quote shows a helpful error, like a chatty debug build
    var quotes = (term.match(/'/g) || []).length;
    if (quotes % 2 === 1 && term.toLowerCase().indexOf("union") < 0 && !/--\s*$/.test(term) && !/or/i.test(term)) {
      res.innerHTML = '<p class="err">SQL error near "' + esc(term) + '": unterminated string literal. (The server prints its errors.)</p>';
      return;
    }
    var r;
    try { r = run(sql); } catch (x) { res.innerHTML = '<p class="err">SQL error: ' + esc(x.message) + "</p>"; return; }
    res.innerHTML = '<p class="muted">' + esc(r.note) + "</p>" + tableHTML(r.cols, r.rows);
  });
})();
