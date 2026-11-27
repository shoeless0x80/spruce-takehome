// API data is written with textContent.
// The email token is read from the fragment, which the browser does not send.
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var page = document.body.getAttribute("data-page");
  if (page === "recover") initRecover();
  else if (page === "cancel") initCancel();

  function hashParam(name) {
    return new URLSearchParams(location.hash.replace(/^#/, "")).get(name) || "";
  }
  function say(el, text) {
    el.replaceChildren();
    var p = document.createElement("p");
    p.textContent = text;
    el.appendChild(p);
  }
  function describe(data) {
    if (data && data.reasons && data.reasons.length) return data.reasons.join("\n");
    if (data && data.error) return data.error;
    return data ? JSON.stringify(data, null, 2) : "request failed";
  }
  function call(method, url, body) {
    var opts = { method: method, credentials: "omit", headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(url, opts).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { if (text) data = JSON.parse(text); } catch (e) { data = null; }
        return { status: res.status, data: data };
      });
    });
  }

  function initRecover() {
    var status = $("status"), form = $("form");
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var token = hashParam("t");
      if (!token) return say(status, "Open the link from your email.");
      if (form.password.value !== form.confirm.value) return say(status, "Passwords do not match.");
      call("POST", "/v1/recoveries/complete", {
        token: token, sms_code: form.sms.value, new_password: form.password.value
      }).then(function (res) {
        if (res.status === 200) {
          form.hidden = true;
          say(status, "Password changed. You've been signed out everywhere.");
          return;
        }
        say(status, describe(res.data));
      }).catch(function () { say(status, "request failed"); });
    });
  }

  function initCancel() {
    var status = $("status");
    $("form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var token = hashParam("ct");
      if (!token) return say(status, "Open the link from your message.");
      call("POST", "/v1/recoveries/cancel", { cancel_token: token }).then(function (res) {
        say(status, res.status === 200
          ? "If a recovery matched that link, it has been cancelled."
          : describe(res.data));
      }).catch(function () { say(status, "request failed"); });
    });
  }
})();
