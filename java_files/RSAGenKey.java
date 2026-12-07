// Task 1: Key Generation 

// Importing libraries 
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.security.SecureRandom;


public class RSAGenKey{

    // Shorthand constants
    private static final BigInteger zero = BigInteger.ZERO;
    private static final BigInteger one = BigInteger.ONE;

    // Secure random source for picking primes and e
    private static final SecureRandom random = new SecureRandom();

    public static void main(String[] args) {
        try {
            if (args.length == 1) {
                // One argument: key size k
                generateRandomKeys(Integer.parseInt(args[0]));
            } 
            else if (args.length == 3) {
                // Three arguments: p, q, e
                generateFromPQE(new BigInteger(args[0]), new BigInteger(args[1]), new BigInteger(args[2]));
            } 
            else {
                // Wrong number of arguments
                System.err.println("Usage: java RSAGenKey k   OR   java RSAGenKey p q e");
            }
        } 
        catch (NumberFormatException ex) {
            // An argument was not a number
            System.err.println("Error: all arguments must be integers.");
        } 
        catch (Exception ex) {
            // Invalid p, q, e, k, or a file write problem
            System.err.println("Error: " + ex.getMessage());
        }
    }


    private static void generateRandomKeys(int k) throws IOException {
        // Need at least 3 bits to get two distinct primes with a valid e
        if (k < 3) {
            throw new IllegalArgumentException("key size k must be at least 3 bits.");
        }

        // Pick two distinct k bit primes
        BigInteger p = BigInteger.probablePrime(k, random);
        BigInteger q;
        // Ensures that p and q are distinct
        do {
            q = BigInteger.probablePrime(k, random);
        } while (q.equals(p));

        // n = p * q
        BigInteger n = p.multiply(q);
        // phi(n) = (p - 1)(q - 1)
        BigInteger phi = p.subtract(one).multiply(q.subtract(one));

        // Pick a random e with 1 < e < phi and gcd(e, phi) = 1
        BigInteger e;
        do {
            e = new BigInteger(phi.bitLength(), random);
        } while (e.compareTo(one) <= 0 || e.compareTo(phi) >= 0 || !gcd(e, phi).equals(one));

        // d = e^-1 mod phi
        BigInteger d = modInverse(e, phi);

        // Shows the chosen primes
        System.out.println("p = " + p);
        System.out.println("q = " + q);
        finish(e, d, n);
    }


    private static void generateFromPQE(BigInteger p, BigInteger q, BigInteger e) throws IOException {
        // p and q must be distinct primes
        if (!p.isProbablePrime(50)) throw new IllegalArgumentException("p = " + p + " is not prime.");
        if (!q.isProbablePrime(50)) throw new IllegalArgumentException("q = " + q + " is not prime.");
        if (p.equals(q)) throw new IllegalArgumentException("p and q must be different primes.");

        // n = p * q
        BigInteger n = p.multiply(q);
        // phi(n) = (p - 1)(q - 1)
        BigInteger phi = p.subtract(one).multiply(q.subtract(one));

        // e must be in range 1 < e < phi
        if (e.compareTo(one) <= 0 || e.compareTo(phi) >= 0) {
            throw new IllegalArgumentException("e must satisfy 1 < e < phi(n) = " + phi + ".");
        }
        // e must be relatively prime to phi
        if (!gcd(e, phi).equals(one)) {
            throw new IllegalArgumentException("gcd(e, phi(n)) = " + gcd(e, phi)
                    + "; e must be relatively prime to phi(n) = " + phi + ".");
        }

        // d = e^-1 mod phi
        BigInteger d = modInverse(e, phi);
        finish(e, d, n);
    }


    // Greates common divisor by Euclids algorithm
    static BigInteger gcd(BigInteger a, BigInteger b) {
        a = a.abs();
        b = b.abs();
        // Replace (a, b) with (b, a mod b) until b is 0
        while (!b.equals(zero)) {
            BigInteger r = a.mod(b);
            a = b;
            b = r;
        }
        return a; // last nonzero remainder
    }


    /*
    Multiplicative inverse of a mod m using the extended Euclidean algorithm. Finds x such that a * x = 1 (mod m) 
     */
    static BigInteger modInverse(BigInteger a, BigInteger m) {
        // Remainders (r) and coefficients of a (s)
        BigInteger oldR = a.mod(m), r = m;
        BigInteger oldS = one, s = zero;

        while (!r.equals(zero)) {
            BigInteger quotient = oldR.divide(r);

            // Next remainder: oldR - quotient * r
            BigInteger tmpR = oldR.subtract(quotient.multiply(r));
            oldR = r;
            r = tmpR;

            // Update the coefficient the same way
            BigInteger tmpS = oldS.subtract(quotient.multiply(s));
            oldS = s;
            s = tmpS;
        }

        // Inverse exists only if gcd(a, m) = 1
        if (!oldR.equals(one)) {
            throw new IllegalArgumentException(a + " has no inverse mod " + m);
        }
        return oldS.mod(m); // make it positive
    }

   

    // Saves both keys and prints them
    private static void finish(BigInteger e, BigInteger d, BigInteger n) throws IOException {
        writeKey("pub_key.txt", "e", e, n); // public key (e, n)
        writeKey("pri_key.txt", "d", d, n); // private key (d, n)

        System.out.println("Public key  (pub_key.txt): e = " + e + ", n = " + n);
        System.out.println("Private key (pri_key.txt): d = " + d + ", n = " + n);
    }

    // Writes the one key file (pub or pri)
    private static void writeKey(String fileName, String label, BigInteger exp, BigInteger n) throws IOException {
        try (PrintWriter out = new PrintWriter(new FileWriter(fileName))) {
            out.println(label + " = " + exp);
            out.println("n = " + n);
        }
    }
}