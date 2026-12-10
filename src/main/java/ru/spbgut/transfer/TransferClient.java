package ru.spbgut.transfer;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import javax.net.ssl.*;
import org.apache.logging.log4j.LogManager;

/** Отправляет один файл и возвращает подтверждение из того же сеанса TLS. */
final class TransferClient {
    /** Локальный профиль с ключами отправителя и сертификатом получателя. */
    private final Identity identity;

    /**
     * Использует ключи отправителя из выбранного каталога.
     *
     * @param profile путь к локальному профилю отправителя
     */
    TransferClient(Path profile) {
        identity = new Identity(profile);
    }

    /**
     * Открывает соединение, сверяет сертификат и передаёт один файл.
     *
     * @param host имя узла или IP-адрес получателя
     * @param port порт сервера в диапазоне от 1 до 65535
     * @param file путь к передаваемому файлу
     * @param cipher обозначение шифра канала из {@link Profiles#CIPHERS}
     * @param algorithm обозначение схемы подписи из {@link Profiles#SIGNATURES}
     * @return текст положительной квитанции с размером файла и алгоритмами
     * @throws Exception при ошибке профиля, файла или соединения, а также при отказе получателя
     */
    String send(String host, int port, Path file, String cipher, String algorithm) throws Exception {
        var pinned = identity.certificate("server");
        var factory = identity.clientContext(pinned).getSocketFactory();
        try (var socket = (SSLSocket) factory.createSocket()) {
            socket.setEnabledProtocols(new String[]{"TLSv1.3"});
            socket.setEnabledCipherSuites(new String[]{Profiles.suite(cipher)});
            socket.connect(new InetSocketAddress(host, port), 5000);
            socket.setSoTimeout(20000);
            authenticate(socket, pinned);
            return exchange(socket, file, algorithm);
        }
    }

    /**
     * Устанавливает TLS и сверяет сертификат узла с заранее согласованным экземпляром.
     *
     * @param socket подключённый клиентский сокет
     * @param pinned согласованный сертификат получателя
     * @throws Exception при ошибке рукопожатия или несовпадении сертификатов
     */
    private void authenticate(SSLSocket socket, X509Certificate pinned) throws Exception {
        socket.startHandshake();
        if (!pinned.equals(socket.getSession().getPeerCertificates()[0])) {
            throw new SSLHandshakeException("Сертификат сервера не совпал.");
        }
    }

    /**
     * Подписывает полученный вызов вместе с файлом и читает квитанцию.
     *
     * @param socket защищённое соединение с проверенным сертификатом сервера
     * @param file путь к исходному файлу
     * @param algorithm схема подписи, выбранная отправителем
     * @return текст подтверждения с размером файла и алгоритмами
     * @throws Exception при ошибке потока, чтения файла или подписи, а также при отказе получателя
     */
    private String exchange(SSLSocket socket, Path file, String algorithm) throws Exception {
        var in = new DataInputStream(socket.getInputStream());
        String suite = socket.getSession().getCipherSuite();
        byte[] nonce = Packet.exact(in, Packet.NONCE_BYTES, Packet.NONCE_BYTES);
        var packet = Packet.signed(file, algorithm, suite, nonce, identity.signingKey(algorithm));
        packet.write(new DataOutputStream(socket.getOutputStream()));
        boolean accepted = in.readBoolean();
        String message = in.readUTF();
        if (!accepted) throw new IOException(message);
        LogManager.getLogger(TransferClient.class).info("Подтверждено: {} байт, {}, {}",
                packet.data().length, suite, algorithm);
        return message + " " + packet.data().length + " байт. " + suite + " / " + algorithm;
    }
}

