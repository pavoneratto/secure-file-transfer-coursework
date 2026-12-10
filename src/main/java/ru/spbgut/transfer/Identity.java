package ru.spbgut.transfer;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Locale;
import javax.net.ssl.*;

/** Читает локальный профиль участника и создаёт контексты TLS. */
final class Identity {
    /** Каталог с сертификатами, личным хранилищем и файлом пароля участника. */
    private final Path directory;

    /**
     * Привязывает профиль к каталогу, подготовленному владельцем.
     *
     * @param directory путь к каталогу профиля
     */
    Identity(Path directory) {
        this.directory = directory;
    }

    /**
     * Загружает публичный сертификат из файла профиля.
     *
     * @param alias имя роли или схемы подписи, по которому выбирается файл {@code .cer}
     * @return сертификат X.509 из указанного файла
     * @throws Exception если сертификат не удалось прочитать или разобрать
     */
    X509Certificate certificate(String alias) throws Exception {
        Path file = directory.resolve(alias.toLowerCase(Locale.ROOT) + ".cer");
        try (var in = Files.newInputStream(file)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    /**
     * Загружает личное хранилище PKCS12 и закрывает файловый поток.
     *
     * @param password пароль для открытия хранилища
     * @return загруженное хранилище ключей и сертификатов
     * @throws Exception если файл недоступен, пароль неверен или хранилище не удаётся загрузить
     */
    private KeyStore store(char[] password) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(directory.resolve("identity.p12"))) {
            keys.load(in, password);
        }
        return keys;
    }

    /**
     * Читает пароль из локального файла профиля и убирает пробельные символы по краям.
     *
     * @return массив символов пароля, который вызывающий код может очистить после использования
     * @throws IOException если файл пароля не удалось прочитать
     */
    private char[] password() throws IOException {
        return Files.readString(directory.resolve("password.txt")).strip().toCharArray();
    }

    /**
     * Извлекает закрытый ключ выбранной схемы отправителя.
     *
     * @param label обозначение схемы из {@link Profiles#SIGNATURES}
     * @return закрытый ключ или {@code null}, если соответствующая запись отсутствует
     * @throws Exception при неизвестной схеме, ошибке загрузки профиля или извлечения ключа
     */
    PrivateKey signingKey(String label) throws Exception {
        Profiles.signature(label);
        char[] secret = password();
        try {
            return (PrivateKey) store(secret).getKey(label.toLowerCase(Locale.ROOT), secret);
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    /**
     * Настраивает серверную аутентификацию по ключу из PKCS12.
     *
     * @return контекст TLS 1.3, настроенный с ключами сервера
     * @throws Exception если профиль не удалось загрузить или криптографический провайдер не смог настроить контекст
     */
    SSLContext serverContext() throws Exception {
        char[] secret = password();
        try {
            var managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            managers.init(store(secret), secret);
            var context = SSLContext.getInstance("TLSv1.3");
            context.init(managers.getKeyManagers(), null, null);
            return context;
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    /**
     * Настраивает доверие к заранее полученному сертификату сервера.
     *
     * @param pinned сертификат сервера, согласованный до подключения
     * @return клиентский контекст TLS 1.3 с заданным сертификатом в хранилище доверия
     * @throws Exception если срок сертификата не соответствует текущей дате или контекст не удалось настроить
     */
    SSLContext clientContext(X509Certificate pinned) throws Exception {
        pinned.checkValidity();
        KeyStore trusted = KeyStore.getInstance("PKCS12");
        trusted.load(null, null);
        trusted.setCertificateEntry("server", pinned);
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(trusted);
        var context = SSLContext.getInstance("TLSv1.3");
        context.init(null, managers.getTrustManagers(), null);
        return context;
    }
}

