// Page auteur : ouvre la photo en taille réelle dans une fenêtre superposée.
// Sans JavaScript, le lien ouvre simplement l'image.
(() => {
  const lien = document.querySelector("[data-photo]");
  if (!lien || typeof HTMLDialogElement === "undefined") return;

  const fenetre = document.createElement("dialog");
  fenetre.className = "photo-viewer";
  fenetre.setAttribute("aria-label", "Photo en taille réelle");

  const image = document.createElement("img");
  image.className = "photo-viewer__image";
  image.alt = lien.querySelector("img")?.alt ?? "";

  const fermer = document.createElement("button");
  fermer.type = "button";
  fermer.className = "photo-viewer__close";
  fermer.textContent = "Fermer";
  fermer.addEventListener("click", () => fenetre.close());

  fenetre.append(image, fermer);
  document.body.append(fenetre);

  // Un clic sur le fond (hors de l'image) ferme la fenêtre ; Échap aussi (natif).
  fenetre.addEventListener("click", (e) => {
    if (e.target === fenetre) fenetre.close();
  });
  fenetre.addEventListener("close", () => lien.focus());

  lien.addEventListener("click", (e) => {
    e.preventDefault();
    image.src = lien.href;
    fenetre.showModal();
    fermer.focus();
  });
})();
