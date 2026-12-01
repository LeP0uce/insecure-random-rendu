# Guide de la démo : Nombres aléatoires prévisibles

Ce guide dit, étape par étape, **quoi taper**, **ce qui doit s'afficher** et **quoi dire**.
Durée : environ 5 minutes. Les valeurs exactes (nombres, jetons) changent à chaque lancement : c'est normal, ce qui compte, ce sont les `true`.

---

## Avant de commencer (la veille)

- Vérifier : `java -version` (17 ou plus) et `python3 --version`.
- Compiler une fois :

```bash
cd java
javac -encoding UTF-8 *.java
```

- Agrandir la police du terminal, et faire une répétition complète.
- Faire des captures d'écran de chaque étape (plan B si l'ordinateur plante).

Phrase pour lancer la démo :
« On va montrer en vrai qu'un jeton fait avec `java.util.Random` se devine, puis que `SecureRandom` résiste à la même attaque. »

---

## Étape 1 : les trois attaques en Java

```bash
java AttackDemo
```

### Attaque 1 : deviner un jeton à partir de deux numéros de commande

Ce qui s'affiche (exemple) :

```
Numéros de commande vus par l'attaquant : -1646713586, 2034155029
Jeton prédit par l'attaquant : 12fe745020372992  (calculé en 2 ms)
Jeton réel envoyé à la victime : 12fe745020372992
Identiques ? true
```

Quoi dire :

- « Le site utilise le même `java.util.Random` pour les numéros de commande, qui sont publics, et pour les jetons de réinitialisation de mot de passe, qui sont secrets. »
- « L'attaquant passe deux commandes et récupère deux numéros. »
- « `Random` a un état de seulement 48 bits. Un numéro en donne déjà 32, il ne reste que 65 536 possibilités : l'ordinateur les teste en 2 millisecondes. »
- « Une fois l'état connu, il calcule les tirages suivants. Il demande la réinitialisation du mot de passe de la victime, et il connaît le jeton avant même qu'elle reçoive l'e-mail. »
- Montrer la ligne `Identiques ? true` : « Le jeton prédit et le vrai jeton sont identiques. L'attaquant peut prendre le compte. »

### Attaque 2 : la graine est l'heure

```
Jetons candidats à essayer : 10001
Le vrai jeton est dans la liste ? true
```

Quoi dire :

- « Autre erreur fréquente : `new Random(System.currentTimeMillis())`. On croit que l'heure est imprévisible, mais l'attaquant sait à quelques secondes près quand il a cliqué. »
- « À 5 secondes près, il n'y a que 10 001 millisecondes possibles, donc 10 001 jetons. Le vrai est dedans. Il lui suffit de les essayer. »

### Attaque 3 : `Math.random()`

```
Valeur prédite   : 0.13252096951185033
Math.random()    : 0.13252096951185033
Identiques ? true
```

Quoi dire :

- « `Math.random()` paraît différent, mais il utilise un `java.util.Random` caché. »
- « Avec deux valeurs observées, on prédit la suivante au chiffre près. »

---

## Étape 2 : la correction

```bash
java SecureTokenService
```

Ce qui s'affiche (exemple) :

```
Algorithme utilisé : NativePRNG
Jeton de reset     : tid6XW2NB0t9uekU9jBgAHYh7h3qI8OIsVMIl4EdtgM
Autre jeton        : 6VBFLsFt9ufML7LIfXxe40lz3R49ynFL3HJG7GezjoA
Code à 6 chiffres  : 718919
```

Quoi dire :

- « On remplace `Random` par `SecureRandom`, un générateur cryptographique : voir les sorties passées ne permet pas de deviner les suivantes. »
- « Il prend son aléa dans le système d'exploitation : ici `NativePRNG`, qui lit `/dev/urandom`. On ne lui donne pas de graine. »
- « Le jeton fait 32 octets, soit 256 bits. Même en testant des milliards de jetons par seconde, on n'y arriverait jamais. »
- « Pour un code à 6 chiffres, on utilise aussi `SecureRandom`, mais il n'y a qu'un million de codes : il faut limiter le nombre d'essais. »

---

## Étape 3 : les pièges

```bash
java Pitfalls
```

Lignes à montrer :

```
SHA1PRNG n°1 : d50ac288b90ede2e
SHA1PRNG n°2 : d50ac288b90ede2e  -> identiques : true
défaut (NativePRNG) : ... / ...  -> identiques : false
```

Quoi dire :

- « Attention : même `SecureRandom` peut devenir prévisible. Avec l'algorithme `SHA1PRNG`, si on appelle `setSeed(42)` avant le premier tirage, la graine remplace l'aléa du système : deux générateurs donnent exactement la même suite. »
- « Avec l'algorithme par défaut, la graine s'ajoute à l'aléa et ne le remplace pas. La règle simple : ne jamais appeler `setSeed` sur un générateur qui sert à des secrets. »
- (Si le temps le permet) « `UUID.randomUUID()` utilise bien un générateur fort d'après la Javadoc, mais il sert à être unique, pas secret. Et `SplittableRandom`, avec la même graine, redonne la même suite : rapide, mais pas fait pour la sécurité. »

---

## Étape 4 : la preuve

```bash
java InsecureRandomTest
```

Doit finir par :

```
OK  Random : jeton prédit à partir de 2 numéros publics (100 essais sur 100)
...
OK  SecureRandom : la même attaque ne prédit rien (0 sur 100)
...
Tous les tests passent
```

Quoi dire :

- « Ce programme vérifie tout seul ce qu'on a affirmé : chaque ligne OK est une affirmation contrôlée par la machine. »
- « Contre `Random`, l'attaque marche 100 fois sur 100. Contre `SecureRandom`, la même attaque ne prédit rien, 0 fois sur 100. »
- « Honnêtement, un test ne prouve pas qu'un générateur est parfait : il montre que l'attaque qui marchait ne marche plus. La sécurité de `SecureRandom` vient de sa conception cryptographique. »

Puis :

```bash
cd ../python
```

---

## Étape 5 : Python

```bash
python3 attack_demo.py
```

Ce qui s'affiche (exemple) :

```
Numéros observés par l'attaquant : 624
Jeton prédit : bb88c29226b0ef0e831063469f781421
Jeton réel   : bb88c29226b0ef0e831063469f781421
Identiques ? True
...
Jetons candidats à essayer : 121
Le vrai jeton est dans la liste ? True
```

Quoi dire :

- « En Python, le module `random` utilise un autre algorithme, le Mersenne Twister. Il est meilleur pour les statistiques, mais pas plus sûr. »
- « Son état est plus gros : il faut 624 valeurs au lieu de 2. Mais chaque valeur se "démélange" exactement, et avec 624 valeurs on reconstruit tout l'état. »
- « Avec une graine prise sur l'heure en secondes, c'est encore pire qu'en Java : sur 2 minutes, seulement 121 jetons possibles. »

Puis la correction :

```bash
python3 secure_tokens.py
python3 test_insecure_random.py
```

Quoi dire :

- « En Python, la solution est le module `secrets` : `secrets.token_urlsafe(32)`. Il prend son aléa dans le système, comme `SecureRandom`. »
- « La documentation de Python dit elle-même que `random` ne doit pas servir à la sécurité. »

Phrase de fin :
« Voilà : un générateur normal est une formule, qui voit quelques sorties connaît toute la suite. Pour un secret, c'est `SecureRandom` en Java et `secrets` en Python. Place à vos questions. »

---

## Bonus (seulement s'il reste du temps)

```bash
cd ../compare
gcc random_c.c -o random_c && ./random_c
node random_js.js
```

Quoi dire :

- « En C, `rand()` avec `srand(time(NULL))` : l'attaquant retrouve le jeton en essayant 121 secondes. Il faut lire `/dev/urandom` ou utiliser `getrandom`. »
- « En JavaScript, c'est `crypto.getRandomValues` à la place de `Math.random`. »

---

## Version courte (si on manque de temps)

```bash
cd java
java AttackDemo
java SecureTokenService
java InsecureRandomTest
```

---

## Questions possibles et réponses courtes

| Question | Réponse |
|---|---|
| Pourquoi ne pas garder `Random` avec une graine secrète ? | Parce que l'état se retrouve à partir des sorties, quelle que soit la graine de départ. |
| `SecureRandom` est-il toujours sûr ? | Non : `setSeed` sur `SHA1PRNG`, ou une implémentation défaillante comme Android avant 4.4 en 2013, le rendent prévisible. |
| Un UUID peut-il servir de jeton ? | Il est généré avec un générateur fort en Java, mais il sert à être unique ; un jeton dédié de 256 bits est plus clair et plus solide. |
| Un jeton imprévisible suffit-il ? | Non : il doit expirer vite, servir une seule fois, être stocké sous forme d'empreinte et comparé en temps constant. |
| `SecureRandom` est plus lent ? | Un peu, mais générer un jeton de temps en temps ne coûte presque rien. On garde `Random` pour les simulations et les jeux. |
