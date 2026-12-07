// Question 3: File Decryption
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.PrintWriter;
import java.util.List;
import java.util.Scanner;
import javax.swing.JOptionPane;

public class RSADecrypt {
    public static char decode(int value) {
        if (value >= 0 && value <= 25) return (char) ('a' + value);
        if (value == 26) return ' ';
        throw new IllegalArgumentException("Invalid encoded value: " + value);
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            String usage = "Usage: java RSADecrypt test.enc pri_key.txt";
            System.out.println(usage);
            JOptionPane.showMessageDialog(null, usage, "RSA Decryption", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        String inputFile = args[0];
        List<String> keys = Files.readAllLines(Path.of(args[1]));
        BigInteger d = new BigInteger(keys.get(0).split("=")[1].trim());
        BigInteger n = new BigInteger(keys.get(1).split("=")[1].trim());
        String outputFile = inputFile.replaceFirst("\\.[^./\\\\]+$", "") + ".dec";
        try (Scanner scanner = new Scanner(Path.of(inputFile));
             PrintWriter writer = new PrintWriter(outputFile)) {
            while (scanner.hasNext()) {
                BigInteger c = new BigInteger(scanner.next());
                int block = c.modPow(d, n).intValueExact();
                int first = block / 10000;
                int second = (block / 100) % 100;
                int third = block % 100;
                writer.print(decode(first));
                writer.print(decode(second));
                writer.print(decode(third));
            }
        }
        String message = "Decryption successful.\nCreated decrypted text file: " + outputFile;
        System.out.println(message);
        JOptionPane.showMessageDialog(null, message, "RSA Decryption", JOptionPane.INFORMATION_MESSAGE);
    }
}

