# Nombres aléatoires prévisibles (Insecure Randomness)

ALTN96 « Le Secure Coding en action », EFREI, 2026-27.
Thème : nombres aléatoires prévisibles, CWE-338 et CWE-330, règle CERT MSC02-J, OWASP Cryptographic Failures.
Langage obligatoire : Java. Second langage : Python. En bonus : C et JavaScript.

Question de départ : **pourquoi un jeton généré avec `java.util.Random` ou `Math.random()` est-il prévisible, et par quoi le remplacer ?**

---

## Sommaire

1. [Comprendre](#1-comprendre)
2. [Démontrer en Java](#2-démontrer-en-java)
3. [Corriger en Java](#3-corriger-en-java)
4. [Prouver et nuancer](#4-prouver-et-nuancer)
5. [Pièges et contre-exemples](#5-pièges-et-contre-exemples)
6. [Comparer avec Python](#6-comparer-avec-python)
7. [Bonus : C et JavaScript](#7-bonus--c-et-javascript)
8. [Cas réels](#8-cas-réels)
9. [Lancer le projet](#9-lancer-le-projet)
10. [À retenir](#10-à-retenir)
11. [Sources](#11-sources)

---

## 1. Comprendre

### Un ordinateur ne sait pas tirer au hasard

Un programme est déterministe : avec les mêmes entrées, il fait toujours la même chose. Pour produire des nombres « au hasard », on utilise un **générateur pseudo-aléatoire** (PRNG) : une formule mathématique qui part d'une valeur de départ, la **graine**, et calcule une suite de nombres qui **ont l'air** aléatoires.

Image simple : un livre de 1 000 pages rempli de nombres. La graine dit à quelle page on commence. Les nombres ont l'air pris au hasard, mais quelqu'un qui connaît le livre et qui voit deux ou trois nombres retrouve la page, et peut lire tous les suivants.

### Deux familles de générateurs

| | Générateur statistique | Générateur cryptographique (CSPRNG) |
|---|---|---|
| Exemples | `java.util.Random`, `Math.random()`, `random` en Python, `rand()` en C | `SecureRandom` en Java, `secrets` en Python, `/dev/urandom` |
| Objectif | Des nombres bien répartis, très vite | Des nombres **impossibles à deviner**, même en connaissant les sorties précédentes |
| Graine | Choisie par le programme (souvent l'heure) | Tirée de l'entropie du système (bruits matériels, événements) |
| Usage | Simulations, jeux, tests, mélange de données | Jetons, mots de passe, clés, sels, identifiants de session |

Le problème n'est pas que `java.util.Random` est « mauvais » : il est fait pour autre chose. Il devient une faille quand on lui demande de produire un **secret**.

### Pourquoi `java.util.Random` est prévisible

`java.util.Random` est un **générateur à congruence linéaire** (LCG). Son état interne est un nombre de **48 bits**, et chaque tirage applique la même formule, donnée dans sa Javadoc :

```
etat = (etat * 0x5DEECE66D + 0xB) mod 2^48
nextInt() = les 32 bits du haut de l'état
```

Conséquences :

- **L'algorithme est public.** La sécurité ne peut reposer que sur l'état.
- **Une sortie révèle presque tout l'état.** Un `nextInt()` donne 32 des 48 bits. Il ne reste que 16 bits inconnus, soit **65 536 possibilités** : un ordinateur les teste en quelques millisecondes.
- **Une fois l'état connu, toute la suite est connue.** On applique la formule et on obtient les tirages suivants.
- **`Math.random()` utilise un `java.util.Random` interne**, donc il a exactement la même faiblesse.

### La graine tirée de l'heure

Écrire `new Random(System.currentTimeMillis())` paraît malin, mais l'heure est **connue de l'attaquant à quelques secondes près** (il sait quand il a cliqué sur « mot de passe oublié »). À 5 secondes près, il ne reste que **10 001 graines** possibles (une par milliseconde) : il peut toutes les essayer.

### Pourquoi c'est une faille

Un jeton de réinitialisation de mot de passe, un identifiant de session ou une clé ne protègent que s'ils sont **impossibles à deviner**. Si l'attaquant peut calculer le jeton envoyé par e-mail à la victime, il peut changer son mot de passe et **prendre son compte**, sans jamais avoir accès à sa boîte mail.

Conditions de l'attaque :

1. Le secret est produit par un générateur statistique (`Random`, `Math.random()`), ou par n'importe quel générateur avec une graine devinable.
2. L'attaquant peut observer quelques sorties du même générateur (numéros de commande, identifiants publics, captcha...) **ou** connaît approximativement la graine (l'heure).
3. Le secret protège quelque chose : un compte, une session, une clé.

---

## 2. Démontrer en Java

Fichiers : [`java/VulnerableTokenService.java`](java/VulnerableTokenService.java), [`java/RandomCracker.java`](java/RandomCracker.java), [`java/AttackDemo.java`](java/AttackDemo.java)

Le service vulnérable utilise **un seul** `java.util.Random` pour deux choses : des numéros de commande (publics) et des jetons de réinitialisation (secrets).

```java
private final Random random = new Random();

public int nextOrderNumber() {            // public : affiché au client
    return random.nextInt();
}

public String newResetToken() {           // secret : envoyé par e-mail
    return String.format("%08x%08x", random.nextInt(), random.nextInt());
}
```

Le jeton fait 64 bits et ressemble à `12fe745020372992` : il **a l'air** solide.

### Attaque 1 : retrouver l'état à partir de deux valeurs publiques

1. L'attaquant passe deux commandes et note les deux numéros reçus.
2. Le premier numéro donne les 32 bits du haut de l'état. Il teste les 65 536 valeurs possibles pour les 16 bits restants.
3. Pour chaque candidat, il applique la formule et regarde si le résultat donne le deuxième numéro. Un seul candidat colle : c'est l'état réel.
4. Il demande la réinitialisation du mot de passe de la victime, puis calcule les deux tirages suivants : c'est le jeton envoyé à la victime.

Résultat constaté :

```
Numéros de commande vus par l'attaquant : -1646713586, 2034155029
Jeton prédit par l'attaquant : 12fe745020372992  (calculé en 2 ms)
Jeton réel envoyé à la victime : 12fe745020372992
Identiques ? true
```

### Attaque 2 : la graine est l'heure

```java
Random r = new Random(System.currentTimeMillis());
```

L'attaquant sait à 5 secondes près quand la demande a eu lieu. Il regénère le jeton pour chaque milliseconde de cette fenêtre : **10 001 jetons candidats**, dont le vrai. Il lui reste à les essayer sur le lien de réinitialisation.

### Attaque 3 : prédire `Math.random()`

Un `double` renvoyé par `Math.random()` contient 26 bits d'un état et 27 bits de l'état suivant. Avec deux valeurs observées, l'attaquant teste 2^22 (environ 4 millions) possibilités en quelques millisecondes, retrouve l'état et **prédit la valeur suivante exacte**.

```
Valeurs vues     : 0.4474179379230814, 0.5761323428454413
Valeur prédite   : 0.13252096951185033  (calculé en 2 ms)
Math.random()    : 0.13252096951185033
Identiques ? true
```

---

## 3. Corriger en Java

Fichier : [`java/SecureTokenService.java`](java/SecureTokenService.java)

```java
private static final SecureRandom RANDOM = new SecureRandom();
private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

public static String newResetToken() {
    byte[] bytes = new byte[32];          // 256 bits
    RANDOM.nextBytes(bytes);
    return ENCODER.encodeToString(bytes); // ex. tid6XW2NB0t9uekU9jBgAHYh7h3qI8OIsVMIl4EdtgM
}
```

| Choix | Pourquoi |
|---|---|
| `java.security.SecureRandom` | Générateur cryptographique : connaître les sorties passées ne permet pas de deviner les suivantes. C'est la solution demandée par CERT MSC02-J. |
| Constructeur par défaut, sans `setSeed` | `SecureRandom` se graine tout seul avec l'entropie du système. Sur Linux et macOS, l'algorithme par défaut est `NativePRNG` (basé sur `/dev/urandom`). |
| 32 octets (256 bits) | Même en essayant des milliards de jetons par seconde, il faudrait bien plus que l'âge de l'univers pour tomber sur le bon. |
| Base64 « URL safe » sans `=` | Le jeton peut être mis directement dans un lien. |
| Générateur réservé aux secrets | Les numéros de commande n'ont pas besoin d'être secrets ; on ne mélange plus valeurs publiques et secrètes. |

Pour un entier (par exemple un code à 6 chiffres), on utilise `RANDOM.nextInt(1_000_000)` sur le `SecureRandom`, jamais sur un `Random`.

---

## 4. Prouver et nuancer

### La preuve : des tests qui tournent

Fichier : [`java/InsecureRandomTest.java`](java/InsecureRandomTest.java)

Le programme de test vérifie tout seul chaque affirmation de ce document. Si l'une est fausse, il s'arrête avec une `AssertionError`.

| Affirmation | Ce que le test vérifie |
|---|---|
| Avec `Random`, deux valeurs publiques suffisent à prédire le jeton | jeton prédit = jeton réel, **100 fois sur 100** |
| Une graine tirée de l'heure se retrouve | le vrai jeton est dans les 10 001 candidats |
| `Math.random()` est prévisible | valeur suivante prédite exactement, 20 fois sur 20 |
| `SecureRandom` résiste à la même attaque | **0 prédiction juste sur 100** |
| Le jeton sûr a la bonne taille et le bon format | 43 caractères, uniquement `A-Z a-z 0-9 - _` |
| Les jetons sûrs ne se répètent pas | aucun doublon sur 10 000 jetons |
| Le piège `setSeed` existe | deux `SHA1PRNG` avec `setSeed(42)` donnent la même suite |
| Une graine fixe donne toujours le même jeton | `new Random(12345)` donne le même jeton à chaque fois |

Le même travail est fait en Python dans [`python/test_insecure_random.py`](python/test_insecure_random.py).

Remarque honnête : un test ne peut pas **prouver** qu'un générateur est imprévisible. Il montre que l'attaque qui marche sur `Random` ne marche plus sur `SecureRandom`. La sécurité de `SecureRandom` repose sur sa conception cryptographique, documentée dans sa Javadoc.

### Les limites de la correction

`SecureRandom` règle la prévisibilité du jeton, pas tout le reste :

- **Durée de vie** : un jeton de réinitialisation doit expirer vite (par exemple 15 minutes) et ne servir **qu'une seule fois**.
- **Stockage** : la base de données devrait garder une **empreinte** (hash) du jeton, pas le jeton lui-même, pour qu'une fuite de la base ne donne pas des jetons utilisables.
- **Comparaison** : comparer le jeton reçu en **temps constant** (`MessageDigest.isEqual` en Java, `secrets.compare_digest` en Python), pour ne pas laisser deviner les caractères un par un grâce au temps de réponse.
- **Codes courts** : un code à 6 chiffres tiré avec `SecureRandom` n'a que 1 million de possibilités. Il faut **limiter le nombre d'essais**.
- **Mauvais usage de `SecureRandom`** : une graine fixe avec certains algorithmes (voir partie 5) ou un environnement défaillant (voir le cas Android, partie 8) annulent la protection.
- **Tout le code doit être corrigé** : un seul `new Random()` oublié pour un secret suffit. Des outils d'analyse statique (par exemple la règle Sonar S2245) détectent ces usages.

---

## 5. Pièges et contre-exemples

Fichier : [`java/Pitfalls.java`](java/Pitfalls.java)

### `setSeed` peut affaiblir un `SecureRandom`

Selon l'algorithme, `setSeed` n'a pas le même effet :

```
SHA1PRNG n°1 : d50ac288b90ede2e
SHA1PRNG n°2 : d50ac288b90ede2e  -> identiques : true
défaut (NativePRNG) : 50d2b439f498ab20 / f7510cd813c86576  -> identiques : false
```

- Avec `SecureRandom.getInstance("SHA1PRNG")`, un `setSeed` appelé **avant le premier tirage remplace** l'entropie : même graine, même suite. Un `SecureRandom` devient alors aussi prévisible qu'un `Random`.
- Avec l'algorithme par défaut, la graine **complète** l'entropie du système et ne la remplace pas.

Règle simple : ne pas appeler `setSeed` sur un `SecureRandom` utilisé pour des secrets.

### `UUID.randomUUID()` : à vérifier avant de l'utiliser comme jeton

La Javadoc indique que l'UUID de version 4 est généré avec un générateur pseudo-aléatoire **cryptographiquement fort**. Il contient 128 bits, dont 6 sont fixes (version et variante) : il reste **122 bits aléatoires**. C'est correct pour un identifiant difficile à deviner, mais :

- son but est d'être **unique**, pas d'être secret ; ce n'est pas un format de jeton ;
- 122 bits, c'est moins que 256 ;
- il dépend de l'implémentation : d'autres plateformes ou bibliothèques peuvent générer des UUID autrement.

Pour un secret, un jeton dédié généré avec `SecureRandom` est plus clair et plus solide.

### `ThreadLocalRandom` et `SplittableRandom` : rapides, pas sûrs

Ils sont plus rapides et plus modernes que `Random`, mais leur Javadoc dit explicitement qu'ils **ne sont pas cryptographiquement sûrs** et renvoie vers `SecureRandom`. Avec la même graine, `SplittableRandom` redonne exactement la même suite.

### Graine fixe oubliée

`new Random(12345)` est pratique pour des tests reproductibles. Oublié en production, il donne **le même jeton à chaque lancement**.

---

## 6. Comparer avec Python

### Le même problème avec `random`

Fichiers : [`python/vulnerable_tokens.py`](python/vulnerable_tokens.py), [`python/mt_cracker.py`](python/mt_cracker.py), [`python/attack_demo.py`](python/attack_demo.py)

Le module `random` de Python utilise le **Mersenne Twister** (MT19937). Il est meilleur que le LCG de Java sur le plan statistique, mais il n'est **pas plus sûr** :

- son état fait 624 mots de 32 bits ;
- chaque sortie de 32 bits est un mot de l'état passé dans une fonction de « mélange » (le *tempering*) qui **s'inverse** exactement ;
- **624 sorties observées suffisent à reconstruire l'état complet**, puis à prédire toutes les suivantes.

Résultat constaté :

```
Numéros observés par l'attaquant : 624
Jeton prédit : bb88c29226b0ef0e831063469f781421  (calculé en 0.7 ms)
Jeton réel   : bb88c29226b0ef0e831063469f781421
Identiques ? True
```

Java demande 2 valeurs, Python 624 : l'attaque est plus longue à préparer, mais elle reste triviale pour un programme. Et avec `random.seed(int(time.time()))`, une fenêtre de 2 minutes ne laisse que **121 graines** (une par seconde).

La documentation de Python le dit elle-même : le module `random` ne doit pas être utilisé pour la sécurité, il faut utiliser `secrets`.

### La correction : `secrets`

Fichier : [`python/secure_tokens.py`](python/secure_tokens.py)

```python
import secrets

token = secrets.token_urlsafe(32)          # 256 bits, utilisable dans une URL
code = f"{secrets.randbelow(1_000_000):06d}"
secrets.compare_digest(recu, attendu)     # comparaison en temps constant
```

`secrets` s'appuie sur la source d'aléa du système d'exploitation (`os.urandom`).

### Ce qui change concrètement

| | Java | Python |
|---|---|---|
| Générateur à éviter | `java.util.Random`, `Math.random()` | `random` (toutes ses fonctions) |
| Algorithme | LCG, état de 48 bits | Mersenne Twister, état de 624 x 32 bits |
| Sorties pour retrouver l'état | **2** `nextInt()` | **624** sorties de 32 bits |
| Générateur sûr | `java.security.SecureRandom` | module `secrets` (ou `random.SystemRandom`) |
| Jeton sûr | `nextBytes` + `Base64.getUrlEncoder()` | `secrets.token_urlsafe(32)` |
| Comparaison en temps constant | `MessageDigest.isEqual` | `secrets.compare_digest` |
| Piège propre au langage | `setSeed` sur `SHA1PRNG`, `UUID` à vérifier | `random.seed(...)` ne rend pas `random` sûr, même avec une graine secrète |

---

## 7. Bonus : C et JavaScript

Fichiers : [`compare/random_c.c`](compare/random_c.c), [`compare/random_js.js`](compare/random_js.js)

| Langage | À éviter | À utiliser |
|---|---|---|
| Java | `Random`, `Math.random()`, `ThreadLocalRandom`, `SplittableRandom` | `SecureRandom` |
| Python | `random` | `secrets` |
| C | `rand()`, surtout avec `srand(time(NULL))` | `getrandom()` (Linux), `getentropy()`, `/dev/urandom` |
| JavaScript | `Math.random()` | `crypto.getRandomValues()`, `crypto.randomUUID()` |

Exemple C constaté : un serveur qui fait `srand(time(NULL))` puis tire un jeton avec `rand()`. L'attaquant essaie les 121 secondes autour de l'heure de la demande et **retrouve le jeton** en moins d'une seconde de calcul. Deux programmes lancés dans la même seconde produisent d'ailleurs exactement la même suite.

---

## 8. Cas réels

### Debian OpenSSL, 2008 (CVE-2008-0166)

Une modification propre à Debian du paquet OpenSSL a rendu son générateur aléatoire **prévisible** (versions 0.9.8c-1 à 0.9.8g-9). Les clés SSH et SSL générées sur les systèmes Debian et Ubuntu pendant cette période pouvaient être devinées par force brute. Debian a demandé de **regénérer toutes les clés** créées avec ces versions, et de considérer comme compromises toutes les clés DSA utilisées sur ces systèmes.

### Android et les portefeuilles Bitcoin, 2013 (CVE-2013-7372)

Le `SecureRandom` d'Android avant la version 4.4 (classe `SHA1PRNG` héritée d'Apache Harmony) était mal initialisé quand l'application ne fournissait pas de graine. Le générateur produisait des valeurs prévisibles, et la faille a été **exploitée en août 2013 pour voler des bitcoins** dans des portefeuilles Android, car les signatures des transactions reposaient sur ces nombres.

Ce cas montre qu'utiliser `SecureRandom` est nécessaire mais pas suffisant : il faut aussi que **l'implémentation** soit correcte, et garder le système à jour.

---

## 9. Lancer le projet

### Prérequis

- JDK 17 ou plus
- Python 3.9 ou plus (aucune bibliothèque externe)
- Optionnel : `gcc` et Node.js 19 ou plus pour la partie bonus

### Structure

```
.
├── README.md                       ce document
├── demo.sh                         démo complète pas à pas (bash)
├── java/
│   ├── VulnerableTokenService.java service vulnérable (Random)
│   ├── RandomCracker.java          attaques : état retrouvé, Math.random, graine = heure
│   ├── AttackDemo.java             démo des trois attaques
│   ├── SecureTokenService.java     service corrigé (SecureRandom)
│   ├── Pitfalls.java               setSeed, UUID, SplittableRandom, graine fixe
│   └── InsecureRandomTest.java     tests (sans JUnit)
├── python/
│   ├── vulnerable_tokens.py        service vulnérable (random)
│   ├── mt_cracker.py               reconstruction de l'état du Mersenne Twister
│   ├── attack_demo.py              démo des attaques
│   ├── secure_tokens.py            service corrigé (secrets)
│   └── test_insecure_random.py     tests Python
└── compare/
    ├── random_c.c                  C : rand() + srand(time) contre /dev/urandom
    └── random_js.js                JavaScript : Math.random contre Web Crypto
```

### Java

```bash
cd java
javac -encoding UTF-8 *.java
java AttackDemo
java SecureTokenService
java Pitfalls
java InsecureRandomTest
```

### Python

```bash
cd python
python3 attack_demo.py
python3 secure_tokens.py
python3 test_insecure_random.py
```

Sous Windows, remplacer `python3` par `python`.

### Bonus C et JavaScript

```bash
cd compare
gcc random_c.c -o random_c && ./random_c
node random_js.js
```

### Tout d'un coup

```bash
bash demo.sh
```

### Résultats attendus

Testé avec JDK 21, Python 3, GCC et Node 22 (les valeurs exactes changent à chaque lancement) :

| Commande | Résultat |
|---|---|
| `java AttackDemo` | les trois attaques affichent `Identiques ? true` ou `Le vrai jeton est dans la liste ? true` |
| `java Pitfalls` | les deux `SHA1PRNG` avec `setSeed(42)` donnent la même suite, pas l'algorithme par défaut |
| `java InsecureRandomTest` | `Tous les tests passent` |
| `python3 attack_demo.py` | jeton prédit = jeton réel après 624 sorties |
| `python3 test_insecure_random.py` | `Tous les tests passent` |

---

## 10. À retenir

1. **Un générateur pseudo-aléatoire est une formule** : qui connaît la formule et l'état connaît toute la suite.
2. **`java.util.Random` et `Math.random()` se cassent avec deux valeurs observées**, et une graine tirée de l'heure ne laisse que quelques milliers de possibilités.
3. **Pour tout secret** (jeton, mot de passe, clé, sel, identifiant de session) : `SecureRandom` en Java, `secrets` en Python, sans graine fixe.
4. **Un jeton imprévisible ne suffit pas** : il doit aussi expirer, servir une seule fois, être stocké sous forme d'empreinte et comparé en temps constant.

Question pour le débat : **un `SecureRandom` est-il toujours sûr ?** (Indices : `setSeed` sur `SHA1PRNG`, et le cas Android de 2013.)

---

## 11. Sources

Sources primaires :

- SEI CERT Oracle Coding Standard for Java, [MSC02-J. Generate strong random numbers](https://cmu-sei.github.io/secure-coding-standards/sei-cert-oracle-coding-standard-for-java/rules/miscellaneous-msc/msc02-j)
- SEI CERT Oracle Coding Standard for Java, [MSC63-J. Ensure that SecureRandom is properly seeded](https://cmu-sei.github.io/secure-coding-standards/sei-cert-oracle-coding-standard-for-java/recommendations/miscellaneous-msc/msc63-j)
- MITRE, [CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)](https://cwe.mitre.org/data/definitions/338.html)
- MITRE, [CWE-330: Use of Insufficiently Random Values](https://cwe.mitre.org/data/definitions/330.html)
- OWASP Top 10:2025, [A04:2025 Cryptographic Failures](https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/) (A02 dans l'édition 2021)
- Oracle, Javadoc de [`java.security.SecureRandom`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/SecureRandom.html), [`java.util.Random`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Random.html), [`java.util.UUID`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/UUID.html), [`ThreadLocalRandom`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/concurrent/ThreadLocalRandom.html), [`SplittableRandom`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/SplittableRandom.html), [`Math.random()`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Math.html#random())
- Python, documentation de [`random`](https://docs.python.org/3/library/random.html) et de [`secrets`](https://docs.python.org/3/library/secrets.html)
- MDN, [`Math.random()`](https://developer.mozilla.org/fr/docs/Web/JavaScript/Reference/Global_Objects/Math/random) et [`Crypto.getRandomValues()`](https://developer.mozilla.org/fr/docs/Web/API/Crypto/getRandomValues)
- Linux man-pages, [`getrandom(2)`](https://man7.org/linux/man-pages/man2/getrandom.2.html)

Cas réels :

- NIST NVD, [CVE-2008-0166](https://nvd.nist.gov/vuln/detail/CVE-2008-0166) (Debian OpenSSL) et [avis de sécurité Debian DSA-1571](https://www.debian.org/security/2008/dsa-1571)
- NIST NVD, [CVE-2013-7372](https://nvd.nist.gov/vuln/detail/CVE-2013-7372) (SecureRandom Android) et [alerte de bitcoin.org](https://bitcoin.org/en/alert/2013-08-11-android)

L'IA a été utilisée pour explorer le sujet et proposer du code. Chaque affirmation de ce document est vérifiée par les tests du projet ou par les sources ci-dessus.
