package ru.spbgut.transfer;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/** Разрешённые пользователю сочетания шифра и алгоритма подписи. */
final class Profiles {
    /** Обозначения шифров, доступные в интерфейсе отправителя. */
    static final List<String> CIPHERS = List.of("AES-GCM", "ChaCha20");
    /** Обозначения схем подписи, которые передаются в кадре. */
    static final List<String> SIGNATURES = List.of("Ed25519", "ECDSA");
    /** Соответствие обозначений шифров именам наборов JSSE. */
    private static final Map<String, String> SUITES = Map.of(
            "AES-GCM", "TLS_AES_128_GCM_SHA256",
            "ChaCha20", "TLS_CHACHA20_POLY1305_SHA256");

    /** Запрещает создание экземпляров справочника. */
    private Profiles() {}

    /**
     * Возвращает точное имя набора TLS по обозначению интерфейса.
     *
     * @param label обозначение шифра из списка {@link #CIPHERS}
     * @return имя набора TLS, принимаемое JSSE
     * @throws IOException если обозначение шифра неизвестно
     */
    static String suite(String label) throws IOException {
        String name = SUITES.get(label);
        if (name == null) throw new IOException("Неизвестный шифр.");
        return name;
    }

    /**
     * Сопоставляет обозначение прикладной подписи с именем алгоритма JCA.
     *
     * @param label обозначение схемы из списка {@link #SIGNATURES}
     * @return имя алгоритма для {@code Signature.getInstance}
     * @throws IOException если обозначение схемы неизвестно
     */
    static String signature(String label) throws IOException {
        return switch (label) {
            case "Ed25519" -> "Ed25519";
            case "ECDSA" -> "SHA256withECDSA";
            default -> throw new IOException("Неизвестная подпись.");
        };
    }

    /**
     * Оставляет только наборы TLS, которые поддерживает приложение.
     *
     * @param supported имена наборов TLS, доступных провайдеру
     * @return массив допустимых наборов в исходном порядке
     */
    static String[] enabled(String[] supported) {
        return Arrays.stream(supported).filter(SUITES::containsValue).toArray(String[]::new);
    }
}

