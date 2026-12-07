// Question 2: File Encryption

// Importing libraries 
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;


public class RSAEncrypt {

    // Largest possible block value (262626), so n must be bigger
    private static final BigInteger MAX_BLOCK = BigInteger.valueOf(262626);

    // Main method 
    public static void main(String[] args) {
        // Check for correct number of arguments
        if (args.length != 2) {
            System.err.println("Usage: java RSAEncrypt <plaintext file> <public key file>");
            return;
        }

        try {
            // Read e and n from the public key file
            BigInteger[] key = readKey(args[1]);
            BigInteger e = key[0];
            BigInteger n = key[1];

            // n must be bigger than any block value
            if (n.compareTo(MAX_BLOCK) <= 0) {
                System.err.println("Error: n = " + n + " must be bigger than 262626. Use a larger key.");
                return;
            }

            // Read the plaintext and turn it into 00-26 codes
            // trailing newlines at the end of the file are dropped
            String text = new String(Files.readAllBytes(Paths.get(args[0]))).stripTrailing();
            List<Integer> codes = encode(text);

            // Pad with spaces so the length is a multiple of 3
            while (codes.size() % 3 != 0) {
                codes.add(26);
            }

            // Encrypt each 3 character block
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < codes.size(); i += 3) {
                // Combine three codes into one number, for example 19, 07, 08 -> 190708
                int m = codes.get(i) * 10000 + codes.get(i + 1) * 100 + codes.get(i + 2);

                // c = m^e mod n
                BigInteger c = BigInteger.valueOf(m).modPow(e, n);

                if (i > 0) out.append(' '); // space between numbers
                out.append(c);
            }

            // Write to <name>.enc, e.g. test.txt -> test.enc
            String outFile = encFileName(args[0]);
            Files.write(Paths.get(outFile), (out + System.lineSeparator()).getBytes());

            System.out.println("Encrypted " + (codes.size() / 3) + " blocks to " + outFile);

        } 
        // Error exceptions 
        catch (IOException ex) {
            // Missing or unreadable file
            System.err.println("Error: could not read/write file: " + ex.getMessage());
        } catch (Exception ex) {
            // Bad key file or other problem
            System.err.println("Error: " + ex.getMessage());
        }
    }

    // Converts text to codes: a-z -> 0-25, whitespace -> 26, other characters skipped
    private static List<Integer> encode(String text) {
        List<Integer> codes = new ArrayList<>();
        for (char ch : text.toLowerCase().toCharArray()) {
            if (ch >= 'a' && ch <= 'z') {
                codes.add(ch - 'a');
            } else if (Character.isWhitespace(ch)) {
                codes.add(26); // spaces, tabs and newlines all become a space
            }
            // punctuation and digits are not in the 00-26 scheme, so they are skipped
        }
        return codes;
    }

    // Reads "e = ..." and "n = ..." from the key file; returns {e, n}
    private static BigInteger[] readKey(String fileName) throws IOException {
        BigInteger e = null, n = null;
        for (String line : Files.readAllLines(Paths.get(fileName))) {
            String[] parts = line.split("=");
            if (parts.length != 2) continue; // skip blank or odd lines

            String label = parts[0].trim();
            BigInteger value = new BigInteger(parts[1].trim());
            if (label.equals("e")) e = value;
            else if (label.equals("n")) n = value;
        }
        if (e == null || n == null) {
            throw new IllegalArgumentException(fileName + " must contain \"e = ...\" and \"n = ...\"");
        }
        return new BigInteger[] { e, n };
    }

    // Replaces the file extension with .enc (test.txt -> test.enc)
    private static String encFileName(String inFile) {
        Path p = Paths.get(inFile);
        String name = p.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String base = (dot > 0) ? name.substring(0, dot) : name;
        Path parent = p.getParent();
        return (parent == null) ? base + ".enc" : parent.resolve(base + ".enc").toString();
    }
}