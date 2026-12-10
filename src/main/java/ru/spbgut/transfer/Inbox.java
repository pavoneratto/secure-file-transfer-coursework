package ru.spbgut.transfer;

import java.io.*;
import java.nio.file.*;

/** Публикует только целиком записанные файлы, сохраняя прежние при совпадении имени. */
final class Inbox {
    /** Каталог для временной записи и окончательных имён принятых файлов. */
    private final Path root;

    /**
     * Подготавливает каталог приёма, создавая при необходимости отсутствующие каталоги.
     *
     * @param root путь, выбранный оператором сервера
     * @throws IOException если каталог не удалось создать или путь занят обычным файлом
     */
    Inbox(Path root) throws IOException {
        this.root = Files.createDirectories(root);
    }

    /**
     * Публикует готовый временный файл под итоговым именем через жёсткую ссылку.
     *
     * @param packet кадр, подпись которого уже проверена получателем
     * @throws IOException при недопустимом или занятом имени либо ошибке операции с файлами
     */
    void save(Packet packet) throws IOException {
        Path target = root.resolve(Packet.safeName(packet.name()));
        Path temp = Files.createTempFile(root, ".receive-", ".part");
        try {
            Files.write(temp, packet.data());
            Files.createLink(target, temp);
        } catch (FileAlreadyExistsException duplicate) {
            throw new IOException("Файл с таким именем уже существует.", duplicate);
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}

