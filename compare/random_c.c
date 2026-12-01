// C : rand() n'est pas fait pour la sécurité. Avec srand(time(NULL)),
// deux programmes lancés dans la même seconde produisent la même suite.
// Source sûre : getrandom() (Linux), getentropy() (Linux, macOS), ou /dev/urandom.
// Compiler : gcc random_c.c -o random_c && ./random_c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void token_from_rand(unsigned seed, char *out) {
    srand(seed);
    for (int i = 0; i < 4; i++) sprintf(out + 8 * i, "%08x", (unsigned)rand());
}

int main(void) {
    char victim[33], attacker[33];
    unsigned now = (unsigned)time(NULL);

    token_from_rand(now, victim);                 // le serveur
    for (unsigned t = now - 60; t <= now + 60; t++) { // l'attaquant teste 121 secondes
        token_from_rand(t, attacker);
        if (memcmp(victim, attacker, 32) == 0) {
            printf("rand() + srand(time) : jeton %s retrouvé (graine %u)\n", victim, t);
            break;
        }
    }

    unsigned char buf[32];
    FILE *f = fopen("/dev/urandom", "rb");
    if (f && fread(buf, 1, sizeof buf, f) == sizeof buf) {
        printf("/dev/urandom : ");
        for (int i = 0; i < 32; i++) printf("%02x", buf[i]);
        printf("\n");
    }
    if (f) fclose(f);
    return 0;
}
