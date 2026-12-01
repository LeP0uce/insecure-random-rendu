// JavaScript : Math.random() n'est pas fait pour la sécurité (le standard ne
// demande aucune garantie cryptographique). Utiliser l'API Web Crypto.
// Lancer : node random_js.js   (Node 19+, ou dans la console d'un navigateur)

console.log("Math.random()           :", Math.random(), "(à ne pas utiliser pour un secret)");

const bytes = new Uint8Array(32);
crypto.getRandomValues(bytes);
console.log("crypto.getRandomValues  :", Buffer.from(bytes).toString("base64url"));
console.log("crypto.randomUUID       :", crypto.randomUUID());
