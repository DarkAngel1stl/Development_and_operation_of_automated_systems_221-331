#include "credwidget.h"
#include "ui_credwidget.h"
#include <QMouseEvent>
#include <QDebug>
#include <openssl/evp.h>


static QByteArray decryptData(const QByteArray &encData, const QByteArray &key, const QByteArray &iv)
{
    if (encData.isEmpty() || key.isEmpty()) return QByteArray();

    QByteArray result;
    result.resize(encData.size());

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return QByteArray();

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL,
                           reinterpret_cast<const unsigned char*>(key.constData()),
                           reinterpret_cast<const unsigned char*>(iv.constData())) != 1) {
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

CredWidget::CredWidget(
    const QString &url,
    const QByteArray &encryptedSecret,
    QWidget *parent)
    : QWidget(parent)
    , ui(new Ui::CredWidget)
    , m_url(url)
    , m_encryptedSecret(encryptedSecret)
{
    ui->setupUi(this);
    ui->lblSite->setText(url);
    ui->edtLogin->setText("********");
    ui->edtPassword->setText("********");
    ui->edtLogin->setReadOnly(true);
    ui->edtPassword->setReadOnly(true);
    ui->edtLogin->setEchoMode(QLineEdit::Normal);
    ui->edtPassword->setEchoMode(QLineEdit::Normal);
}

CredWidget::~CredWidget()
{
    delete ui;
}

void CredWidget::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        emit clicked();
    }
    QWidget::mousePressEvent(event);
}

bool CredWidget::tryDecrypt(const QByteArray &key, QString &outLogin, QString &outPassword) const
{
    QByteArray iv = QByteArray::fromHex("00010203040506070809101112131415");

    QByteArray decrypted = decryptData(m_encryptedSecret, key, iv);
    if (decrypted.isEmpty()) return false;

    QList<QByteArray> parts = decrypted.split(':');
    if (parts.size() != 2) return false;

    outLogin = QString::fromUtf8(parts[0]);
    outPassword = QString::fromUtf8(parts[1]);


    decrypted.fill(0);
    parts.clear();

    return true;
}
