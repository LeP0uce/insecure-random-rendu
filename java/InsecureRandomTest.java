import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

// Preuve vérifiable (sans dépendance JUnit).
// Lancer : java InsecureRandomTest   (après javac -encoding UTF-8 *.java)
public class InsecureRandomTest {

    static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
        System.out.println("OK  " + message);
    }

    public static void main(String[] args) throws Exception {
        // --- La faille existe ---
        int success = 0;
        for (int i = 0; i < 100; i++) {
            VulnerableTokenService shop = new VulnerableTokenService();
            RandomCracker c = RandomCracker.fromTwoInts(shop.nextOrderNumber(), shop.nextOrderNumber());
            String predicted = VulnerableTokenService.toToken(c.nextInt(), c.nextInt());
            if (predicted.equals(shop.newResetToken())) success++;
        }
        check(success == 100, "Random : jeton prédit à partir de 2 numéros publics (100 essais sur 100)");

        long t = System.currentTimeMillis();
        String token = VulnerableTokenService.tokenForSeed(t);
        List<String> candidates = RandomCracker.candidatesAroundTime(t + 4_000, 5_000);
        check(candidates.contains(token), "Random(heure) : jeton retrouvé parmi " + candidates.size() + " candidats");

        int mathOk = 0;
        for (int i = 0; i < 20; i++) {
            RandomCracker m = RandomCracker.fromTwoDoubles(Math.random(), Math.random());
            if (m != null && m.nextDouble() == Math.random()) mathOk++;
        }
        check(mathOk == 20, "Math.random() : valeur suivante prédite à partir de deux (20 essais sur 20)");

        // --- La correction résiste aux mêmes attaques ---
        SecureRandom sr = new SecureRandom();
        int predictedSecure = 0;
        for (int i = 0; i < 100; i++) {
            RandomCracker c = RandomCracker.fromTwoInts(sr.nextInt(), sr.nextInt());
            if (c != null && c.nextInt() == sr.nextInt()) predictedSecure++;
        }
        check(predictedSecure == 0, "SecureRandom : la même attaque ne prédit rien (0 sur 100)");

        String secureToken = SecureTokenService.newResetToken();
        check(secureToken.length() == 43, "jeton sûr : 32 octets = 256 bits = 43 caractères Base64");
        check(secureToken.matches("[A-Za-z0-9_-]+"), "jeton sûr : uniquement des caractères utilisables dans une URL");

        Set<String> seenTokens = new HashSet<>();
        for (int i = 0; i < 10_000; i++) seenTokens.add(SecureTokenService.newResetToken());
        check(seenTokens.size() == 10_000, "jeton sûr : aucun doublon sur 10 000 jetons");

        // --- Les pièges existent vraiment ---
        SecureRandom a = SecureRandom.getInstance("SHA1PRNG");
        SecureRandom b = SecureRandom.getInstance("SHA1PRNG");
        a.setSeed(42L);
        b.setSeed(42L);
        byte[] ba = new byte[16], bb = new byte[16];
        a.nextBytes(ba);
        b.nextBytes(bb);
        check(Arrays.equals(ba, bb), "piège : SHA1PRNG + setSeed(42) donne toujours la même suite");

        check(VulnerableTokenService.tokenForSeed(12345).equals(VulnerableTokenService.tokenForSeed(12345)),
                "piège : graine fixe = jeton identique à chaque lancement");

        System.out.println("Tous les tests passent");
    }
}
