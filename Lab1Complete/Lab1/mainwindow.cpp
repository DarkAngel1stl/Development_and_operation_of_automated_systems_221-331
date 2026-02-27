#include "mainwindow.h"
#include "ui_mainwindow.h"
#include "credwidget.h"

#include <QListWidget>
#include <QListWidgetItem>
#include <QJsonDocument>
#include <QJsonValue>
#include <QJsonObject>
#include <QJsonArray>
#include <QFile>
#include <QMessageBox>
#include <QDebug>
#include <QCryptographicHash>
#include <QBuffer>

#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/err.h>
#include <qclipboard.h>

static QByteArray iv_ba = QByteArray::fromHex("00010203040506070809101112131415");


static QByteArray decryptFileData(const QByteArray &encryptedData, const QByteArray &key)
{
    if (encryptedData.isEmpty() || key.isEmpty()) return QByteArray();

    QByteArray result;
    result.resize(encryptedData.size());

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return QByteArray();

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL,
                           reinterpret_cast<const unsigned char*>(key.constData()),
                           reinterpret_cast<const unsigned char*>(iv_ba.constData())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    int outlen = 0;
    int tmplen = 0;

    if (EVP_DecryptUpdate(ctx,
                          reinterpret_cast<unsigned char*>(result.data()),
                          &outlen,
                          reinterpret_cast<const unsigned char*>(encryptedData.constData()),
                          encryptedData.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    if (EVP_DecryptFinal_ex(ctx,
                            reinterpret_cast<unsigned char*>(result.data() + outlen),
                            &tmplen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    outlen += tmplen;
    result.resize(outlen);
    EVP_CIPHER_CTX_free(ctx);

    return result;
}


static QByteArray decryptSecretData(const QByteArray &encryptedSecret, const QByteArray &key)
{
    if (encryptedSecret.isEmpty() || key.isEmpty()) return QByteArray();

    QByteArray encData = QByteArray::fromHex(encryptedSecret);

    QByteArray result;
    result.resize(encData.size());

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return QByteArray();

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL,
                           reinterpret_cast<const unsigned char*>(key.constData()),
                           reinterpret_cast<const unsigned char*>(iv_ba.constData())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    int outlen = 0;
    int tmplen = 0;

    if (EVP_DecryptUpdate(ctx,
                          reinterpret_cast<unsigned char*>(result.data()),
                          &outlen,
                          reinterpret_cast<const unsigned char*>(encData.constData()),
                          encData.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    if (EVP_DecryptFinal_ex(ctx,
                            reinterpret_cast<unsigned char*>(result.data() + outlen),
                            &tmplen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    outlen += tmplen;
    result.resize(outlen);
    EVP_CIPHER_CTX_free(ctx);

    return result;
}

bool MainWindow::decryptFile(const QString &pin, const QString &fileName)
{
    QFile credsFile(fileName);
    if (!credsFile.open(QFile::ReadOnly)) {
        QMessageBox::critical(this, "Ошибка!", "Файл учётных данных не найден");
        return false;
    }

    QByteArray encryptedData = QByteArray::fromHex(credsFile.readAll());
    credsFile.close();

    QByteArray key = QCryptographicHash::hash(pin.toUtf8(), QCryptographicHash::Sha256);

    QByteArray decryptedData = decryptFileData(encryptedData, key);
    if (decryptedData.isEmpty()) {
        return false;
    }
    QJsonParseError json_err;
    QJsonDocument jsonDoc = QJsonDocument::fromJson(decryptedData, &json_err);
    if (json_err.error != QJsonParseError::NoError) {
        return false;
    }

    m_fileKey = key;

    if (m_jsonRootObj) {
        delete m_jsonRootObj;
    }
    m_jsonRootObj = new QJsonObject(jsonDoc.object());

    return true;
}

void MainWindow::updateList(const QString &searchString)
{
    if (!m_jsonRootObj) return;

    ui->listWidget->clear();
    QJsonArray credsArray = (*m_jsonRootObj)["creds"].toArray();

    for (const QJsonValue &value : credsArray) {
        QJsonObject obj = value.toObject();
        QString urlName = obj["url"].toString();

        if (!searchString.isEmpty() && !urlName.contains(searchString, Qt::CaseInsensitive))
            continue;

        QString secretHex = obj["secret"].toString();
        QByteArray encryptedSecret = secretHex.toUtf8();

        CredWidget *tmpWidget = new CredWidget(urlName, encryptedSecret);
        connect(tmpWidget, &CredWidget::clicked, this, &MainWindow::onCredentialClicked);

        QListWidgetItem *item = new QListWidgetItem();
        item->setSizeHint(tmpWidget->sizeHint());
        ui->listWidget->addItem(item);
        ui->listWidget->setItemWidget(item, tmpWidget);
    }
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
    , m_jsonRootObj(nullptr)
    , m_mode(ModeFirstPin)
    , m_selectedWidget(nullptr)
{
    ui->setupUi(this);
    connect(ui->edtPin, &QLineEdit::textChanged, this, &MainWindow::on_edtPin_textChanged);
    connect(ui->edtPin, &QLineEdit::returnPressed, this, &MainWindow::on_edtPin_returnPressed);

    ui->lblPinMessage->setVisible(false);
    ui->stackedWidget->setCurrentIndex(1);

    m_inputDelay.setSingleShot(true);
    m_inputDelay.setInterval(500);
    connect(&m_inputDelay, &QTimer::timeout, this, [this]() {
        updateList(ui->lineEdit->text());
    });
}

MainWindow::~MainWindow()
{
    m_fileKey.fill(0);
    delete ui;
}

void MainWindow::on_pushButton_clicked()
{
    updateList(ui->lineEdit->text());
}

void MainWindow::on_lineEdit_textChanged(const QString &arg1)
{
    m_inputDelay.start();
}

void MainWindow::on_edtPin_textChanged(const QString &arg1)
{
    if (m_mode == ModeFirstPin) {
        QTimer::singleShot(500, this, [this, arg1]() {
            if (arg1 != ui->edtPin->text()) return;
            if (arg1.isEmpty()) return;
            if (decryptFile(arg1, "creds.json")) {
                ui->lblPinMessage->setVisible(false);
                ui->edtPin->clear();
                ui->stackedWidget->setCurrentIndex(0);
                updateList();
                m_mode = ModeIdle;
            } else {
                ui->lblPinMessage->setText("Неверный ПИН-код");
                ui->lblPinMessage->setVisible(true);
                ui->edtPin->clear();
            }
        });
    }
    else if (m_mode == ModeSecondPin) {
        if (!arg1.isEmpty()) {
            ui->lblPinMessage->setText("Нажмите Enter для подтверждения");
            ui->lblPinMessage->setVisible(true);
        } else {
            ui->lblPinMessage->setVisible(false);
        }
    }
}

void MainWindow::on_edtPin_returnPressed()
{
    QString pin = ui->edtPin->text();
    if (pin.isEmpty()) return;


    if (m_mode == ModeFirstPin) {

        if (decryptFile(pin, "creds.json")) {
            ui->lblPinMessage->setVisible(false);
            ui->edtPin->clear();
            ui->stackedWidget->setCurrentIndex(0);
            updateList();
            m_mode = ModeIdle;
        } else {
            ui->lblPinMessage->setText("Неверный ПИН-код");
            ui->lblPinMessage->setVisible(true);
            ui->edtPin->clear();
        }
    }
    else if (m_mode == ModeSecondPin && m_selectedWidget) {

        QByteArray key = QCryptographicHash::hash(pin.toUtf8(), QCryptographicHash::Sha256);

        if (key == m_fileKey) {

            QByteArray encryptedSecret = m_selectedWidget->getEncryptedSecret();

            QByteArray decryptedSecret = decryptSecretData(encryptedSecret, key);

            if (!decryptedSecret.isEmpty()) {
                QJsonParseError json_err;
                QJsonDocument jsonDoc = QJsonDocument::fromJson(decryptedSecret, &json_err);

                if (json_err.error == QJsonParseError::NoError && jsonDoc.isObject()) {
                    QJsonObject secretObj = jsonDoc.object();

                    QString login = secretObj["login"].toString();
                    QString password = secretObj["password"].toString();

                    QDialog *dialog = new QDialog(this);
                    dialog->setWindowTitle("Учётные данные");
                    dialog->setModal(true);
                    dialog->resize(400, 250);

                    QVBoxLayout *layout = new QVBoxLayout(dialog);

                    QLabel *urlLabel = new QLabel(QString("<h3>%1</h3>").arg(m_selectedWidget->getUrl()));
                    urlLabel->setAlignment(Qt::AlignCenter);
                    layout->addWidget(urlLabel);

                    QHBoxLayout *loginLayout = new QHBoxLayout();
                    QLineEdit *loginEdit = new QLineEdit(login);
                    loginEdit->setReadOnly(true);
                    QPushButton *copyLoginBtn = new QPushButton("Копировать");
                    copyLoginBtn->setMaximumWidth(100);
                    loginLayout->addWidget(new QLabel("Логин:"));
                    loginLayout->addWidget(loginEdit);
                    loginLayout->addWidget(copyLoginBtn);

                    QHBoxLayout *passLayout = new QHBoxLayout();
                    QLineEdit *passEdit = new QLineEdit(password);
                    passEdit->setReadOnly(true);
                    QPushButton *copyPassBtn = new QPushButton("Копировать");
                    copyPassBtn->setMaximumWidth(100);
                    passLayout->addWidget(new QLabel("Пароль:"));
                    passLayout->addWidget(passEdit);
                    passLayout->addWidget(copyPassBtn);

                    layout->addLayout(loginLayout);
                    layout->addLayout(passLayout);

                    QPushButton *closeBtn = new QPushButton("Закрыть");
                    closeBtn->setMaximumWidth(100);
                    layout->addWidget(closeBtn, 0, Qt::AlignCenter);

                    connect(copyLoginBtn, &QPushButton::clicked, [login]() {
                        QApplication::clipboard()->setText(login);
                        QMessageBox::information(nullptr, "Скопировано", "Логин скопирован в буфер обмена");
                    });

                    connect(copyPassBtn, &QPushButton::clicked, [password]() {
                        QApplication::clipboard()->setText(password);
                        QMessageBox::information(nullptr, "Скопировано", "Пароль скопирован в буфер обмена");
                    });

                    connect(closeBtn, &QPushButton::clicked, dialog, &QDialog::accept);

                    dialog->exec();

                    ui->lblPinMessage->setVisible(false);
                    m_selectedWidget = nullptr;
                    m_mode = ModeIdle;
                    ui->stackedWidget->setCurrentIndex(0);
                } else {
                    qDebug() << "Failed to parse JSON:" << json_err.errorString();
                    ui->lblPinMessage->setText("Ошибка формата данных");
                    ui->lblPinMessage->setVisible(true);
                }
            } else {
                qDebug() << "Failed to decrypt secret";
                ui->lblPinMessage->setText("Ошибка расшифровки");
                ui->lblPinMessage->setVisible(true);
            }
        } else {
            qDebug() << "Key mismatch";
            ui->lblPinMessage->setText("Неверный ПИН-код");
            ui->lblPinMessage->setVisible(true);
        }
        ui->edtPin->clear();
    }
}

void MainWindow::onCredentialClicked()
{
    CredWidget *widget = qobject_cast<CredWidget*>(sender());
    if (!widget) return;

    m_selectedWidget = widget;
    m_mode = ModeSecondPin;

    ui->lblPinMessage->setText("Введите ПИН-код для расшифровки");
    ui->lblPinMessage->setVisible(false);
    ui->edtPin->clear();
    ui->stackedWidget->setCurrentIndex(1);
}
