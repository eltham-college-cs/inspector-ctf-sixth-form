// Northgate Sixth Form staff portal: login check
// v0.3: TODO move this check to the server before launch!

var STAFF_PASSWORD = "N0rthgate-Staff-2026!";

// encrypted flag, only decrypts with the correct password
var vault = [13, 105, 48, 49, 58, 28, 11, 7, 58, 93, 50, 7, 18, 17, 9, 95, 86, 67, 109, 87, 83, 43, 111, 2, 1, 10, 11, 8, 23, 24];

function unlock(data, key) {
  return data.map(function (n, i) { return String.fromCharCode(n ^ key.charCodeAt(i % key.length)); }).join("");
}

document.getElementById("login").addEventListener("submit", function (e) {
  e.preventDefault();
  var pw = document.getElementById("pw").value;
  var out = document.getElementById("result");
  if (pw === STAFF_PASSWORD) {
    out.innerHTML = '<p class="ok">Access granted.</p><div class="reveal">' + unlock(vault, pw) + "</div>";
  } else {
    out.innerHTML = '<p class="err">Access denied. Incorrect password.</p>';
  }
});
