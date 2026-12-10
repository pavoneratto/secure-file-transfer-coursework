package ru.spbgut.transfer;

import java.io.Console;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import javafx.application.Application;
import org.apache.logging.log4j.LogManager;

/** Общая точка запуска клиента JavaFX, консольного клиента и сервера. */
public final class Main {
    /** Запрещает создание экземпляров точки входа. */
    private Main() {}

    /**
     * Запускает выбранный режим. При исключении записывает причину в журнал и завершает процесс с кодом 1.
     *
     * @param args аргументы команды, пустой массив запускает графический клиент
     */
    public static void main(String[] args) {
        System.setProperty("transfer.role", args.length > 0 && args[0].equals("serve") ? "server" : "client");
        try {
            run(args);
        } catch (Exception failure) {
            LogManager.getLogger(Main.class).error("Ошибка: {}", describe(failure));
            System.exit(1);
        }
    }

    /**
     * Выбирает режим по имени команды и числу аргументов.
     *
     * @param args аргументы запуска без имени программы
     * @throws Exception при ошибке команды, загрузки профиля, запуска интерфейса или сетевой операции
     */
    private static void run(String[] args) throws Exception {
        if (args.length == 0 || (args.length == 1 && args[0].equals("gui"))) {
            Application.launch(SenderWindow.class);
        } else if (args.length == 5 && args[0].equals("serve")) {
            new TransferServer(Path.of(args[3]), Path.of(args[4])).listen(args[1], port(args[2]));
        } else if (args.length == 7 && args[0].equals("send")) {
            String result = new TransferClient(Path.of(args[3])).send(
                    args[1], port(args[2]), Path.of(args[4]), args[5], args[6]);
            printLine(result);
        } else if (args.length == 1 && args[0].equals("help")) {
            printLine("gui | serve HOST PORT PROFILE INBOX | send HOST PORT PROFILE FILE CIPHER SIGN");
        } else {
            throw new IllegalArgumentException("Неверная команда. Список команд: java -jar secure-transfer.jar help");
        }
    }

    /**
     * Печатает строку в кодировке терминала, а при перенаправлении вывода использует UTF-8.
     *
     * @param text строка для вывода
     */
    private static void printLine(String text) {
        Console console = System.console();
        PrintWriter writer = console == null
                ? new PrintWriter(System.out, true, StandardCharsets.UTF_8)
                : console.writer();
        writer.println(text);
        writer.flush();
    }

    /**
     * Разбирает номер порта TCP.
     *
     * @param text десятичная запись порта
     * @return номер порта от 1 до 65535 включительно
     * @throws IllegalArgumentException если строка не задаёт целое число в допустимом диапазоне
     */
    static int port(String text) {
        try {
            int value = Integer.parseInt(text);
            if (value >= 1 && value <= 65535) return value;
        } catch (NumberFormatException ignored) {
            // Все ошибки ввода номера порта имеют одно сообщение.
        }
        throw new IllegalArgumentException("Порт должен быть числом от 1 до 65535.");
    }

    /**
     * Переводит типичные ошибки соединения в короткое сообщение оператору.
     *
     * @param failure причина отказа
     * @return пояснение для известной ошибки, исходное сообщение или имя класса исключения
     */
    static String describe(Throwable failure) {
        if (failure instanceof javax.net.ssl.SSLHandshakeException) return "Не удалось подтвердить TLS-соединение.";
        if (failure instanceof java.net.ConnectException) return "Сервер недоступен. Проверьте адрес и порт.";
        if (failure instanceof java.nio.file.NoSuchFileException) return "Не найден файл профиля или данных.";
        return failure.getMessage() == null ? failure.getClass().getSimpleName() : failure.getMessage();
    }
}

