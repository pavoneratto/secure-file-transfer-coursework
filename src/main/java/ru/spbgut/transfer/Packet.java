package ru.spbgut.transfer;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.regex.Pattern;

/**
 * Кадр передачи одного файла. Содержит данные, необходимые для проверки подписи.
 *
 * @param name имя файла без компонентов пути
 * @param algorithm обозначение схемы подписи в протоколе, {@code Ed25519} или {@code ECDSA}
 * @param data исходные байты файла, включая пустой массив для файла длиной ноль
 * @param proof байты цифровой подписи кадра для данного сеанса
 */
record Packet(String name, String algorithm, byte[] data, byte[] proof) {
    /** Предельный размер содержимого одного файла в байтах. */
    static final int MAX_BYTES = 8 * 1024 * 1024;
    /** Длина одноразового вызова сервера в байтах. */
    static final int NONCE_BYTES = 32;
    /** Маркер версии кадра SFT1 в сетевом порядке байтов. */
    private static final int MAGIC = 0x53465431;
    /** Допустимый набор символов и ограничение длины имени файла. */
    private static final Pattern SAFE = Pattern.compile("[\\p{L}\\p{N}_-][\\p{L}\\p{N} ._-]{0,119}");
    /** Зарезервированные Windows имена устройств, включая варианты с расширением. */
    private static final Pattern DEVICE = Pattern.compile(
            "(?i)(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\\..*)?");

    /**
     * Проверяет имя для сохранения на Windows и Unix.
     *
     * @param value имя, предложенное отправителем
     * @return исходное имя после успешной проверки
     * @throws IOException если имя пустое, содержит запрещённые символы или зарезервировано
     */
    static String safeName(String value) throws IOException {
        if (!SAFE.matcher(value).matches() || DEVICE.matcher(value).matches()
                || value.endsWith(".") || value.endsWith(" ")) {
            throw new IOException("Недопустимое имя файла.");
        }
        return value;
    }

    /**
     * Считывает ровно указанное число байтов в пределах лимита.
     *
     * @param in поток на начале поля
     * @param length объявленная длина поля в байтах
     * @param limit максимальная допустимая длина поля в байтах
     * @return считанные байты в исходном порядке
     * @throws IOException при недопустимой длине, обрыве потока или ошибке чтения
     */
    static byte[] exact(DataInputStream in, int length, int limit) throws IOException {
        if (length < 0 || length > limit) throw new IOException("Недопустимая длина поля.");
        byte[] bytes = in.readNBytes(length);
        if (bytes.length != length) throw new EOFException("Передача прервана.");
        return bytes;
    }

    /**
     * Формирует пакет из локального файла и подписи текущего сеанса.
     *
     * @param path путь к обычному файлу на стороне отправителя
     * @param algorithm обозначение схемы подписи
     * @param suite фактически согласованный набор шифров TLS
     * @param nonce одноразовый вызов, полученный от сервера
     * @param key закрытый ключ выбранной схемы
     * @return кадр с исходными байтами файла и рассчитанной подписью
     * @throws Exception при недопустимых пути, имени или размере, ошибке чтения или подписи
     */
    static Packet signed(Path path, String algorithm, String suite, byte[] nonce,
                         PrivateKey key) throws Exception {
        if (path.getFileName() == null || Files.isDirectory(path)) {
            throw new IOException("Выберите файл вместо каталога.");
        }
        if (!Files.isRegularFile(path)) throw new IOException("Файл не найден.");
        String name = safeName(path.getFileName().toString());
        try (var in = Files.newInputStream(path)) {
            byte[] data = in.readNBytes(MAX_BYTES + 1);
            if (data.length > MAX_BYTES) throw new IOException("Файл больше 8 МиБ.");
            var packet = new Packet(name, algorithm, data, new byte[0]);
            var signer = Signature.getInstance(Profiles.signature(algorithm));
            signer.initSign(key);
            packet.update(signer, suite, nonce);
            return new Packet(name, algorithm, data, signer.sign());
        }
    }

    /**
     * Передаёт заголовок и содержимое кадра в объект подписи в порядке, заданном протоколом.
     *
     * @param signature объект подписи, подготовленный для подписания или проверки
     * @param suite фактически согласованный набор шифров TLS
     * @param nonce одноразовый вызов текущего сеанса
     * @throws Exception при ошибке кодирования заголовка или обновления подписи
     */
    private void update(Signature signature, String suite, byte[] nonce) throws Exception {
        var header = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(header)) {
            out.writeInt(MAGIC);
            out.write(nonce);
            out.writeUTF(suite);
            out.writeUTF(algorithm);
            out.writeUTF(name);
            out.writeInt(data.length);
        }
        signature.update(header.toByteArray());
        signature.update(data);
    }

    /**
     * Проверяет подпись по открытому ключу из доверенного профиля.
     *
     * @param key открытый ключ отправителя для заявленной схемы подписи
     * @param suite набор шифров TLS, установленный для соединения
     * @param nonce вызов, выданный получателем в текущем сеансе
     * @return {@code true}, если подпись действительна для кадра и сеанса, иначе {@code false}
     * @throws Exception при неизвестной схеме, непригодном ключе или ошибке обработки подписи
     */
    boolean verified(PublicKey key, String suite, byte[] nonce) throws Exception {
        var verifier = Signature.getInstance(Profiles.signature(algorithm));
        verifier.initVerify(key);
        update(verifier, suite, nonce);
        return verifier.verify(proof);
    }

    /**
     * Читает поля кадра и проверяет ограничения перед чтением содержимого и подписи.
     *
     * @param in поток на начале кадра
     * @return разобранный кадр для последующей криптографической проверки
     * @throws IOException при неизвестной версии или схеме, недопустимом имени, длине поля или ошибке чтения
     */
    static Packet read(DataInputStream in) throws IOException {
        if (in.readInt() != MAGIC) throw new IOException("Неизвестная версия кадра.");
        String name = safeName(in.readUTF());
        String algorithm = in.readUTF();
        Profiles.signature(algorithm);
        byte[] data = exact(in, in.readInt(), MAX_BYTES);
        return new Packet(name, algorithm, data, exact(in, in.readInt(), 256));
    }

    /**
     * Записывает кадр через установленный защищённый канал и сбрасывает буфер вывода.
     *
     * @param out поток вывода текущего соединения
     * @throws IOException при ошибке кодирования, записи или сброса буфера
     */
    void write(DataOutputStream out) throws IOException {
        out.writeInt(MAGIC);
        out.writeUTF(name);
        out.writeUTF(algorithm);
        out.writeInt(data.length);
        out.write(data);
        out.writeInt(proof.length);
        out.write(proof);
        out.flush();
    }
}

