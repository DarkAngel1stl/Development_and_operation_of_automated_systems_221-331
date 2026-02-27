#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTimer>
#include <QByteArray>

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class CredWidget;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

    void updateList(const QString &searchString = "");
    bool decryptFile(const QString &pin, const QString &fileName = "D:\\Project\\Lab1\\build\\Desktop_Qt_6_10_2_MSVC2022_64bit-Debug\\creds.json");

private slots:
    void on_pushButton_clicked();
    void on_lineEdit_textChanged(const QString &arg1);
    void on_edtPin_textChanged(const QString &arg1);
    void on_edtPin_returnPressed();
    void onCredentialClicked();

private:
    enum Mode {
        ModeFirstPin,
        ModeSecondPin,
        ModeIdle
    };

    Ui::MainWindow *ui;
    QJsonObject *m_jsonRootObj = nullptr;
    QTimer m_inputDelay;
    QByteArray m_fileKey;
    Mode m_mode;
    CredWidget *m_selectedWidget;
};

#endif // MAINWINDOW_H
