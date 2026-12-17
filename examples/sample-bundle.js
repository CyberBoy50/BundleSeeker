/*! jQuery JavaScript Library v1.12.4 | (c) jQuery Foundation */
(function(){var config={
  apiKey: "FAKEKEY1234567890abcdef",
  endpoint: "https://staging-api.internal.example.com/v1/users",
  backup: "http://192.168.1.50:8080/admin/panel",
  stripe: "sk_live_FAKEFAKEFAKEFAKE1234",
  aws: "AKIAFAKEFAKEFAKEFAKE",
  debugPath: "/api/debug/users"
};
function render(userInput){ document.getElementById("x").innerHTML = userInput; }
function run(code){ return eval(code); }
console.log("boot", config.endpoint);
// TODO: remove hardcoded password before launch, auth bypass risk
fetch("/api/v2/orders"); fetch("/api/v2/users/{id}");
})();
//# sourceMappingURL=main.bundle.js.map
