// Boutons « Copier » des blocs de commandes. Aucune injection HTML : uniquement textContent.
(function () {
  "use strict";
  if (!navigator.clipboard) return;
  document.querySelectorAll(".terminal").forEach(function (bloc) {
    var code = bloc.querySelector("code");
    if (!code) return;
    var bouton = document.createElement("button");
    bouton.type = "button";
    bouton.className = "terminal__copy";
    bouton.textContent = "Copier";
    bouton.addEventListener("click", function () {
      var texte = Array.prototype.map.call(code.querySelectorAll(".terminal__line"), function (ligne) {
        return ligne.dataset.cmd;
      }).join("\n");
      navigator.clipboard.writeText(texte).then(function () {
        bouton.textContent = "Copié";
        bouton.dataset.state = "ok";
        setTimeout(function () { bouton.textContent = "Copier"; delete bouton.dataset.state; }, 1800);
      });
    });
    bloc.appendChild(bouton);
  });
})();
