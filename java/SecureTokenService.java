import java.security.SecureRandom;
import java.util.Base64;

// CORRIGÉ : java.security.SecureRandom (CERT MSC02-J).
//  - Générateur cryptographiquement sûr : connaître des sorties passées ne permet
//    pas de deviner les suivantes, et la graine vient de l'entropie du système.
//  - 32 octets = 256 bits : impossible à deviner par force brute.
//  - Base64 "URL safe" sans padding : utilisable directement dans un lien.
//  - Pas de setSeed, pas de graine fixe : on laisse SecureRandom se graine tout seul.
//  - Le même générateur ne sert qu'aux secrets ; les numéros de commande
//    n'ont pas besoin d'être secrets et n'ont pas à partager son état.
public class SecureTokenService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    static final int TOKEN_BYTES = 32;

    public static String newResetToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        return ENCODER.encodeToString(bytes);
    }

    // Pour les cas qui exigent des entiers (ex. code à 6 chiffres) : nextInt(bound) sur SecureRandom.
    // Attention : 6 chiffres = 1 million de possibilités, il faut alors limiter le nombre d'essais.
    public static String newSixDigitCode() {
        return String.format("%06d", RANDOM.nextInt(1_000_000));
    }

    public static void main(String[] args) {
        System.out.println("Algorithme utilisé : " + RANDOM.getAlgorithm());
        System.out.println("Jeton de reset     : " + newResetToken());
        System.out.println("Autre jeton        : " + newResetToken());
        System.out.println("Code à 6 chiffres  : " + newSixDigitCode());
    }
}
