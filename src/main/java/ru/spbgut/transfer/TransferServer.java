package ru.spbgut.transfer;

import java.io.*;
import java.net.*;
import java.nio.file.Path;
import java.security.*;
import javax.net.ssl.*;
import org.apache.logging.log4j.*;

/** Обслуживает по одному сеансу, отделяя сбой клиента от цикла приёма. */
final class TransferServer {
    /** Журнал запуска приёмника и результатов обработки соединений. */
    private static final Logger LOG = LogManager.getLogger(TransferServer.class);
    /** Криптографический генератор одноразовых вызовов сервера. */
    private final SecureRandom random = new SecureRandom();
    /** Серверный профиль для TLS и проверки подписей отправителя. */
    private final Identity identity;
    /** Хранилище полностью принятых файлов. */
    private final Inbox inbox;

    /**
     * Привязывает доверенные ключи и хранилище получателя.
     *
     * @param profile путь к профилю сервера
     * @param directory каталог для принятых файлов
     * @throws IOException если каталог приёма не удалось подготовить
     */
    TransferServer(Path profile, Path directory) throws IOException {
        identity = new Identity(profile);
        inbox = new Inbox(directory);
    }

    /**
     * Привязывает TLS-сокет к указанному адресу и последовательно принимает соединения.
     *
     * @param host локальный адрес или имя интерфейса для прослушивания
     * @param port номер порта или 0 для назначения свободного порта системой
     * @throws Exception при ошибке настройки TLS, привязки сокета или приёма соединения
     */
    void listen(String host, int port) throws Exception {
        var factory = identity.serverContext().getServerSocketFactory();
        try (var listener = (SSLServerSocket) factory.createServerSocket()) {
            listener.setEnabledProtocols(new String[]{"TLSv1.3"});
            listener.setEnabledCipherSuites(Profiles.enabled(listener.getSupportedCipherSuites()));
            listener.bind(new InetSocketAddress(host, port));
            LOG.info("Приём включён, порт {}", listener.getLocalPort());
            while (!listener.isClosed()) handle((SSLSocket) listener.accept());
        }
    }

    /**
     * Настраивает ожидание чтения, выдаёт одноразовый вызов и обслуживает соединение.
     *
     * @param socket принятый TLS-сокет, который закрывается после обработки
     */
    private void handle(SSLSocket socket) {
        try (socket) {
            socket.setSoTimeout(15000);
            socket.startHandshake();
            var out = new DataOutputStream(socket.getOutputStream());
            byte[] nonce = new byte[Packet.NONCE_BYTES];
            random.nextBytes(nonce);
            out.write(nonce);
            out.flush();
            receive(socket, out, nonce);
        } catch (Exception failure) {
            LOG.warn("Сеанс завершён без квитанции: {}", failure.getClass().getSimpleName());
        }
    }

    /**
     * Читает кадр и возвращает квитанцию с подтверждением публикации или отказом.
     *
     * @param socket соединение после рукопожатия TLS
     * @param out поток для отправки результата по этому же соединению
     * @param nonce вызов, уже отправленный клиенту
     * @throws IOException при ошибке отправки квитанции
     */
    private void receive(SSLSocket socket, DataOutputStream out, byte[] nonce) throws IOException {
        boolean accepted = false;
        String message;
        try {
            var packet = Packet.read(new DataInputStream(socket.getInputStream()));
            accept(packet, socket.getSession().getCipherSuite(), nonce);
            accepted = true;
            message = "Файл принят.";
        } catch (Exception failure) {
            LOG.warn("Приём отклонён: {}", failure.getClass().getSimpleName());
            message = failure instanceof IOException && failure.getMessage() != null
                    && failure.getClass() == IOException.class ? failure.getMessage() : "Приём отклонён.";
        }
        out.writeBoolean(accepted);
        out.writeUTF(message);
        out.flush();
    }

    /**
     * Проверяет срок сертификата и подпись, затем сохраняет файл.
     *
     * @param packet полученный кадр, прошедший проверку формата
     * @param suite согласованный в соединении набор шифров TLS
     * @param nonce вызов сервера в текущем сеансе
     * @throws Exception при ошибке схемы, сертификата или подписи либо невозможности сохранить файл
     */
    void accept(Packet packet, String suite, byte[] nonce) throws Exception {
        Profiles.signature(packet.algorithm());
        var cert = identity.certificate(packet.algorithm());
        cert.checkValidity();
        if (!packet.verified(cert.getPublicKey(), suite, nonce)) {
            throw new IOException("Подпись отправителя не подтверждена.");
        }
        inbox.save(packet);
        LOG.info("Принято: {} байт, {}, {}", packet.data().length, suite, packet.algorithm());
    }
}

