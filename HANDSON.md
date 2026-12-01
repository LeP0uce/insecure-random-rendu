# Faire l'attaque toi-même (vrai serveur local)

Besoin : un JDK (rien à installer d'autre). Tout se passe dans le dossier `java/`.

## 1. Compiler

```bash
cd java
javac -encoding UTF-8 VulnServer.java Attacker.java
```

## 2. Lancer le serveur vulnérable (laisse ce terminal ouvert)

```bash
java VulnServer
```

Il écrit `Serveur demarre sur http://localhost:8000`.

## 3. Jouer l'attaquant, dans le navigateur

- Ouvre `http://localhost:8000/order` → note le **numéro 1**.
- Recharge (ou rouvre) `http://localhost:8000/order` → note le **numéro 2**.

Ces deux numéros sont « publics » : n'importe quel client les voit.

## 4. Prédire le jeton (dans un deuxième terminal)

```bash
cd java
java Attacker <numero1> <numero2>
```

Exemple : `java Attacker 761171335 -1340720378`
Il affiche `Jeton predit : b80a5ec85d268ffc`.

## 5. Vérifier

Ouvre `http://localhost:8000/victim-token` : c'est le jeton qui serait envoyé par e-mail à la victime. **Il est identique à ta prédiction.**

Tu as calculé le secret de la victime sans jamais lire son e-mail, juste avec deux numéros publics.

## Pour arrêter

Dans le terminal du serveur : `Ctrl + C`. Chaque nouveau lancement de `VulnServer` repart d'un état différent, donc refais `/order` deux fois à chaque fois.

## Et la version sûre ?

Remplace, dans `VulnServer.java`, `new java.util.Random()` par `new java.security.SecureRandom()` (et enlève l'import `Random` si besoin), recompile, relance : avec les deux mêmes numéros, `Attacker` ne retrouve plus l'état (`Aucun etat trouve...`) et ta prédiction ne tombe plus jamais juste.
