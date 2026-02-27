#ifndef CREDWIDGET_H
#define CREDWIDGET_H

#include "ui_credwidget.h"
#include <QWidget>
#include <QByteArray>

namespace Ui {
class CredWidget;
}

class CredWidget : public QWidget
{
    Q_OBJECT

public:
    explicit CredWidget(
        const QString &url,
        const QByteArray &encryptedSecret,
        QWidget *parent = nullptr);
    ~CredWidget();

    QString getUrl() const { return m_url; }
    bool tryDecrypt(const QByteArray &key, QString &outLogin, QString &outPassword) const;
public:
    void updateCredentials(const QString &login, const QString &password) {
        ui->edtLogin->setText(login);
        ui->edtPassword->setText(password);
    }
    QByteArray getEncryptedSecret() const { return m_encryptedSecret; }

signals:
    void clicked();

protected:
    void mousePressEvent(QMouseEvent *event) override;

private:
    Ui::CredWidget *ui;
    QString m_url;
    QByteArray m_encryptedSecret;
};

#endif // CREDWIDGET_H
