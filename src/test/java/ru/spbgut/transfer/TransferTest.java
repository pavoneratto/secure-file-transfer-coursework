package ru.spbgut.transfer;

import static org.junit.jupiter.api.Assertions.*;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.stream.Stream;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;

class TransferTest {
    @TempDir Path directory;
    private static final byte[] CHALLENGE = new byte[Packet.NONCE_BYTES];
    private static final String SUITE = "TLS_AES_128_GCM_SHA256";

    private KeyPair keys(String label) throws Exception {
        return KeyPairGenerator.getInstance(label.equals("ECDSA") ? "EC" : "Ed25519").generateKeyPair();
    }

    private Packet signed(String label, KeyPair keys) throws Exception {
        var file = directory.resolve("Отчёт 1.bin");
        Files.write(file, new byte[]{0, -1, 32, 0});
        return Packet.signed(file, label, SUITE, CHALLENGE, keys.getPrivate());
    }

    private DataInputStream wire(Packet packet) throws IOException {
        var bytes = new ByteArrayOutputStream();
        packet.write(new DataOutputStream(bytes));
        return new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()));
    }

    @ParameterizedTest @ValueSource(strings = {"Ed25519", "ECDSA"})
    void signedPacketSurvivesEncoding(String algorithm) throws Exception {
        var identity = keys(algorithm);
        var original = signed(algorithm, identity);
        var copy = Packet.read(wire(original));
        assertEquals(original.name(), copy.name());
        assertArrayEquals(original.data(), copy.data());
        assertTrue(copy.verified(identity.getPublic(), SUITE, CHALLENGE));
    }

    @ParameterizedTest @ValueSource(strings = {"file", "name", "nonce", "suite", "key"})
    void proofBindsContentAndSession(String change) throws Exception {
        var pair = keys("Ed25519");
        var packet = signed("Ed25519", pair);
        byte[] nonce = CHALLENGE.clone();
        String suite = SUITE;
        PublicKey trusted = pair.getPublic();
        switch (change) {
            case "file" -> packet.data()[0] ^= 1;
            case "name" -> packet = new Packet("other.bin", packet.algorithm(), packet.data(), packet.proof());
            case "nonce" -> nonce[0] ^= 1;
            case "suite" -> suite = Profiles.suite("ChaCha20");
            case "key" -> trusted = keys("Ed25519").getPublic();
        }
        assertFalse(packet.verified(trusted, suite, nonce));
    }

    @ParameterizedTest @ValueSource(strings = {"../old", "dir/file", "dir\\file", "CON", "com1.txt",
            "file ", "x.", "x:y", ".part", "", "LPT².log"})
    void invalidFilenameIsRejected(String name) {
        assertThrows(IOException.class, () -> Packet.safeName(name));
    }

    @Test void directoryAndRootHaveReadableDiagnostic() throws Exception {
        var key = keys("Ed25519").getPrivate();
        for (Path path : new Path[]{directory, directory.toAbsolutePath().getRoot()}) {
            IOException error = assertThrows(IOException.class,
                    () -> Packet.signed(path, "Ed25519", SUITE, CHALLENGE, key));
            assertEquals("Выберите файл вместо каталога.", error.getMessage());
        }
    }

    @ParameterizedTest @ValueSource(ints = {0, 1, Packet.MAX_BYTES})
    void acceptedFileBoundaries(int size) throws Exception {
        var path = directory.resolve("sample.bin");
        Files.write(path, new byte[size]);
        var result = Packet.signed(path, "Ed25519", SUITE, CHALLENGE, keys("Ed25519").getPrivate());
        assertEquals(size, result.data().length);
    }

    @Test void oversizeIsRejected() throws Exception {
        var path = directory.resolve("large.bin");
        Files.write(path, new byte[Packet.MAX_BYTES + 1]);
        var key = keys("Ed25519").getPrivate();
        assertThrows(IOException.class, () -> Packet.signed(path, "Ed25519", SUITE, CHALLENGE, key));
    }

    @ParameterizedTest @ValueSource(ints = {-1, 3, 257})
    void invalidOrTruncatedFieldFails(int length) {
        var in = new DataInputStream(new ByteArrayInputStream(new byte[2]));
        assertThrows(IOException.class, () -> Packet.exact(in, length, 256));
    }

    @Test void unknownFrameVersionFails() {
        var in = new DataInputStream(new ByteArrayInputStream(new byte[4]));
        assertThrows(IOException.class, () -> Packet.read(in));
    }

    @Test void duplicatePreservesOriginalAndRemovesTemporaryFile() throws Exception {
        var inbox = new Inbox(directory);
        inbox.save(new Packet("a.txt", "ECDSA", new byte[]{7}, new byte[0]));
        assertThrows(IOException.class, () -> inbox.save(new Packet("a.txt", "ECDSA", new byte[]{8}, new byte[0])));
        assertArrayEquals(new byte[]{7}, Files.readAllBytes(directory.resolve("a.txt")));
        try (Stream<Path> files = Files.list(directory)) { assertEquals(1L, files.count()); }
    }

    @Test void supportedSuitesAreFiltered() throws Exception {
        String good = Profiles.suite("ChaCha20");
        assertArrayEquals(new String[]{good}, Profiles.enabled(new String[]{"legacy", good}));
        assertThrows(IOException.class, () -> Profiles.suite("legacy"));
        assertThrows(IOException.class, () -> Profiles.signature("other"));
    }

    @ParameterizedTest @ValueSource(strings = {"0", "65536", "-1", "abc", ""})
    void portErrorsHaveOneMessage(String value) {
        assertThrows(IllegalArgumentException.class, () -> Main.port(value));
    }

    @ParameterizedTest @ValueSource(ints = {1, 9443, 65535})
    void portBoundsAreAccepted(int port) {
        assertEquals(port, Main.port(Integer.toString(port)));
    }
}

