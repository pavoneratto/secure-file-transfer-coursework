package ru.spbgut.transfer;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import javafx.application.Application;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.*;
import org.apache.logging.log4j.LogManager;

/** Окно выбора файла, адреса получателя и двух независимых алгоритмов. */
public final class SenderWindow extends Application {
    /** Имя узла или IP-адрес сервера, введённый отправителем. */
    private final TextField host = new TextField("127.0.0.1");
    /** Текстовое поле номера порта приёмника. */
    private final TextField port = new TextField("9443");
    /** Поле пути к локальному профилю отправителя. */
    private final TextField profile = new TextField("client");
    /** Поле пути к передаваемому файлу, заполняемое вручную или через системный диалог. */
    private final TextField file = new TextField();
    /** Список доступных шифров для соединения TLS. */
    private final ComboBox<String> cipher = choices(Profiles.CIPHERS);
    /** Список схем прикладной подписи файла. */
    private final ComboBox<String> signature = choices(Profiles.SIGNATURES);
    /** Кнопка запуска отправки, которую блокируют на время обмена. */
    private final Button send = new Button("Передать файл");
    /** Строка состояния для хода передачи, квитанции и ошибки. */
    private final Label status = new Label("Готово к отправке.");

    /** Создаёт экземпляр для загрузчика JavaFX. */
    public SenderWindow() {}

    /**
     * Строит форму отправки и связывает кнопки с действиями.
     *
     * @param stage главное окно, предоставленное JavaFX
     */
    @Override public void start(Stage stage) {
        var title = new Label("Защищённая передача файлов");
        title.setStyle("-fx-font-size: 23px; -fx-font-weight: bold;");
        var form = form(stage);
        send.setId("send"); status.setId("status");
        send.setDefaultButton(true);
        send.setOnAction(event -> submit());
        status.setWrapText(true);
        status.setMinHeight(46);
        var root = new VBox(14, title, form, send, new Separator(), status);
        root.setPadding(new Insets(22));
        stage.setTitle("Передача файлов");
        stage.setScene(new Scene(root, 595, 440));
        stage.setMinWidth(530);
        stage.setMinHeight(450);
        stage.show();
    }

    /**
     * Собирает поля отправки и добавляет кнопку выбора файла.
     *
     * @param stage окно-владелец системного диалога
     * @return сетка полей, подписей и кнопки выбора файла
     */
    private GridPane form(Stage stage) {
        var grid = new GridPane();
        grid.setHgap(12); grid.setVgap(9);
        var flexible = new ColumnConstraints();
        flexible.setHgrow(Priority.ALWAYS);
        grid.getColumnConstraints().addAll(new ColumnConstraints(140), flexible);
        host.setId("host"); port.setId("port"); profile.setId("profile"); file.setId("file");
        cipher.setId("cipher"); signature.setId("signature");
        var choose = new Button("Обзор…");
        choose.setOnAction(event -> browse(stage));
        var picker = new HBox(6, file, choose);
        HBox.setHgrow(file, Priority.ALWAYS);
        grid.addRow(0, new Label("Адрес сервера"), host);
        grid.addRow(1, new Label("Порт"), port);
        grid.addRow(2, new Label("Профиль клиента"), profile);
        grid.addRow(3, new Label("Файл"), picker);
        grid.addRow(4, new Label("Шифрование TLS"), cipher);
        grid.addRow(5, new Label("Подпись файла"), signature);
        return grid;
    }

    /**
     * Создаёт список без свободного ввода и выбирает первый элемент, если он есть.
     *
     * @param values варианты в порядке отображения
     * @return настроенный выпадающий список
     */
    private static ComboBox<String> choices(List<String> values) {
        var box = new ComboBox<String>();
        box.getItems().addAll(values);
        box.getSelectionModel().selectFirst();
        box.setMaxWidth(Double.MAX_VALUE);
        return box;
    }

    /**
     * Сохраняет абсолютный путь при подтверждении системного диалога.
     *
     * @param stage окно-владелец диалога выбора файла
     */
    private void browse(Stage stage) {
        File chosen = new FileChooser().showOpenDialog(stage);
        if (chosen != null) file.setText(chosen.getAbsolutePath());
    }

    /** Снимает значения формы в потоке JavaFX и передаёт работу фоновой задаче. */
    private void submit() {
        try {
            if (file.getText().isBlank()) throw new IllegalArgumentException("Выберите файл.");
            String address = host.getText().strip();
            if (address.isEmpty()) throw new IllegalArgumentException("Введите адрес сервера.");
            int number = Main.port(port.getText().strip());
            var client = new TransferClient(Path.of(profile.getText()));
            Path source = Path.of(file.getText());
            String encryption = cipher.getValue();
            String signing = signature.getValue();
            startTask(new SendTask(() -> client.send(address, number, source, encryption, signing)));
        } catch (RuntimeException failure) {
            failed(failure);
        }
    }

    /** Фоновая задача с параметрами, снятыми в потоке интерфейса. */
    private static final class SendTask extends Task<String> {
        /** Операция отправки с параметрами, сохранёнными перед запуском фонового потока. */
        private final Callable<String> request;

        /**
         * Сохраняет операцию отправки для выполнения в фоновом потоке.
         *
         * @param request операция, возвращающая текст квитанции
         */
        SendTask(Callable<String> request) {
            this.request = request;
        }

        /**
         * Выполняет подготовленную операцию отправки.
         *
         * @return текст положительной квитанции
         * @throws Exception если отправка или приём квитанции завершились ошибкой
         */
        @Override protected String call() throws Exception {
            return request.call();
        }
    }

    /**
     * Запускает фоновый поток и блокирует повторную отправку до получения результата.
     *
     * @param task задача отправки, которую предстоит запустить
     */
    private void startTask(Task<String> task) {
        send.setDisable(true);
        status.setText("Передача…");
        task.setOnSucceeded(event -> { send.setDisable(false); status.setText(task.getValue()); });
        task.setOnFailed(event -> { send.setDisable(false); failed(task.getException()); });
        var worker = new Thread(task, "file-sender");
        worker.setDaemon(true);
        worker.start();
    }

    /**
     * Показывает причину отказа, оставляя форму доступной для исправления.
     *
     * @param failure исключение при обработке формы или фоновой отправке
     */
    private void failed(Throwable failure) {
        String message = Main.describe(failure);
        status.setText("Ошибка. " + message);
        LogManager.getLogger(SenderWindow.class).warn("Отправка отклонена: {}", message);
    }
}

