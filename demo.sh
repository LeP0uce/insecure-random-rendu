#!/usr/bin/env bash
# Démo complète : "Nombres aléatoires prévisibles".
# Prérequis : JDK 17+, Python 3.9+. Optionnel : gcc, node 19+.
# Lancer depuis le dossier du projet :  bash demo.sh
set -e
cd "$(dirname "$0")"
JAVA="java -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8"
pause() { echo; read -rp "--- Entrée pour continuer ---"; echo; }

echo "=== 1. JAVA : trois attaques contre java.util.Random et Math.random() ==="
cd java
javac -encoding UTF-8 *.java
$JAVA AttackDemo
pause

echo "=== 2. JAVA : version corrigée avec SecureRandom ==="
$JAVA SecureTokenService
pause

echo "=== 3. JAVA : pièges de la fiche ==="
$JAVA Pitfalls
pause

echo "=== 4. JAVA : tests ==="
$JAVA InsecureRandomTest
cd ..
pause

echo "=== 5. PYTHON : random (Mersenne Twister) est aussi prévisible ==="
cd python
python3 attack_demo.py
pause
echo "=== 6. PYTHON : version corrigée avec secrets, et tests ==="
python3 secure_tokens.py
echo
python3 test_insecure_random.py
cd ..
pause

echo "=== 7. BONUS : C et JavaScript ==="
cd compare
if command -v gcc >/dev/null; then
  TMP=$(mktemp -d)
  gcc random_c.c -o "$TMP/random_c" && "$TMP/random_c"
  rm -rf "$TMP"
else
  echo "(gcc absent : partie C sautée)"
fi
if command -v node >/dev/null; then
  node random_js.js
else
  echo "(node absent : partie JS sautée)"
fi
