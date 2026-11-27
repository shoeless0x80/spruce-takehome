// API data is written with textContent. Keys stay in the inputs.
// The email token is read from the fragment, which the browser does not send.
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var page = document.body.getAttribute("data-page");
  if (page === "recover") initRecover();
  else if (page === "cancel") initCancel();
  else if (page === "demo") initDemo();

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
  function call(method, url, headers, body) {
    var opts = { method: method, credentials: "omit", headers: headers || {} };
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
  function show(el, req) {
    req.then(function (res) { el.textContent = describe(res.data); return res; })
      .catch(function () { el.textContent = "request failed"; });
  }

  function initRecover() {
    var status = $("status"), form = $("form");
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var token = hashParam("t");
      if (!token) return say(status, "Open the link from your email.");
      if (form.password.value !== form.confirm.value) return say(status, "Passwords do not match.");
      call("POST", "/v1/recoveries/complete", {}, {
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
      call("POST", "/v1/recoveries/cancel", {}, { cancel_token: token }).then(function (res) {
        say(status, res.status === 200
          ? "If a recovery matched that link, it has been cancelled."
          : describe(res.data));
      }).catch(function () { say(status, "request failed"); });
    });
  }

  function appHash(url) {
    var u;
    try { u = new URL(url); } catch (e) { return ""; }
    if ((u.protocol !== "http:" && u.protocol !== "https:") || u.hash.length < 2) return "";
    if (u.pathname !== "/recover" && u.pathname !== "/cancel") return "";
    return u.pathname + u.hash;
  }
  function link(parent, url, label) {
    var href = appHash(url || "");
    if (!href) return;
    var a = document.createElement("a");
    a.href = href;
    a.target = "_blank";
    a.rel = "noreferrer";
    a.textContent = label;
    parent.appendChild(a);
  }
  function para(parent, text) {
    var p = document.createElement("p");
    p.textContent = text;
    parent.appendChild(p);
  }

  function initDemo() {
    var key = $("demo-key"), agentOut = $("agent-out"), orgOut = $("org-out");
    var people = [];
    function person(name) {
      for (var i = 0; i < people.length; i++) if (people[i].name === name) return people[i];
      return null;
    }
    function bearer(select) {
      var p = person(select.value);
      return { Authorization: "Bearer " + (p ? p.credential : "") };
    }
    function accountID(select) {
      var p = person(select.value);
      return p ? p.account_id : "";
    }
    function fill(select, rows, preferred) {
      select.replaceChildren();
      rows.forEach(function (p) {
        var o = document.createElement("option");
        o.value = p.name;
        o.textContent = p.label;
        select.appendChild(o);
      });
      if (preferred) select.value = preferred;
    }
    function apply(rows) {
      people = rows || [];
      fill($("act-agent"), people.filter(function (p) { return p.credential_type === "api_key"; }), "agent");
      fill($("act-admin"), people.filter(function (p) { return p.role === "org_admin"; }), "coadmin_b");
      var accounts = people.filter(function (p) { return p.credential_type === "session"; });
      fill($("agent-account"), accounts, "patient");
      fill($("inbox-account"), accounts, "patient");
    }
    function load() {
      return call("GET", "/demo/personas", { "X-Demo-Key": key.value }).then(function (res) {
        if (res.status !== 200 || !Array.isArray(res.data)) {
          say($("demo-status"), describe(res.data));
          return;
        }
        apply(res.data);
        say($("demo-status"), "Demo ready.");
      });
    }
    $("load-demo").addEventListener("click", function () {
      load().catch(function () { say($("demo-status"), "request failed"); });
    });
    $("reset-demo").addEventListener("click", function () {
      call("POST", "/demo/reset", { "X-Demo-Key": key.value }).then(function (res) {
        if (res.status !== 200) return say($("demo-status"), describe(res.data));
        return load();
      }).catch(function () { say($("demo-status"), "request failed"); });
    });
    $("start").addEventListener("click", function () {
      show(agentOut, call("POST", "/v1/support/recoveries", bearer($("act-agent")), {
        account_id: accountID($("agent-account")),
        ticket_id: $("ticket").value,
        reason: $("reason").value,
        verification_performed: ["name"]
      }).then(function (res) {
        if (res.data && res.data.recovery_id) {
          $("senior-id").value = res.data.recovery_id;
          $("org-id").value = res.data.recovery_id;
        }
        return res;
      }));
    });
    $("senior-approve").addEventListener("click", function () {
      show(agentOut, call("POST", "/v1/support/recoveries/" + encodeURIComponent($("senior-id").value) + "/approve", bearer($("act-agent"))));
    });
    $("list-pending").addEventListener("click", function () {
      show(orgOut, call("GET", "/v1/org/recoveries", bearer($("act-admin"))).then(function (res) {
        var rows = res.data && res.data.recoveries;
        if (rows && rows[0]) $("org-id").value = rows[0].recovery_id;
        return res;
      }));
    });
    $("org-approve").addEventListener("click", function () {
      show(orgOut, call("POST", "/v1/org/recoveries/" + encodeURIComponent($("org-id").value) + "/approve", bearer($("act-admin"))));
    });
    $("refresh").addEventListener("click", function () {
      var inbox = $("inbox");
      call("GET", "/demo/outbox?account_id=" + encodeURIComponent(accountID($("inbox-account"))), {
        "X-Demo-Key": key.value
      }).then(function (res) {
        inbox.replaceChildren();
        if (res.status !== 200) return say(inbox, describe(res.data));
        (res.data.messages || []).forEach(function (m) {
          var box = document.createElement("div");
          box.className = "msg";
          var payload = m.payload || {};
          para(box, m.channel + " " + m.template);
          if (payload.message) para(box, payload.message);
          if (payload.code) para(box, "SMS code " + payload.code);
          link(box, payload.recover_url, "Open recovery link");
          link(box, payload.cancel_url, "Open cancel link");
          inbox.appendChild(box);
        });
      }).catch(function () { say(inbox, "request failed"); });
    });
  }
})();
