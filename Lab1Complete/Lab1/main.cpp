#include "mainwindow.h"
#include <QApplication>
#include <Windows.h>
#include <QCryptographicHash>
#include <QByteArrayView>
#include <QMessageBox>

typedef long long QWORD;

int main(int argc, char *argv[]){
    QApplication a(argc, argv);

    QWORD imageBase = (QWORD) GetModuleHandle(NULL);
    QWORD textAddress = imageBase + 0x1000;

    PIMAGE_DOS_HEADER pIDH = reinterpret_cast<PIMAGE_DOS_HEADER>(imageBase);
    qDebug() << QByteArray(reinterpret_cast<char*>(&pIDH->e_magic), 2);
    PIMAGE_NT_HEADERS pINH = reinterpret_cast<PIMAGE_NT_HEADERS>(imageBase + pIDH->e_lfanew);
    size_t sizeOfCode = pINH->OptionalHeader.SizeOfCode;
    qDebug() << QByteArray(reinterpret_cast<char*>(&pINH->Signature), 4);

    QByteArray calculatedHash = QCryptographicHash::hash(QByteArrayView(reinterpret_cast<char*>(textAddress), sizeOfCode), QCryptographicHash::Sha256);
    qDebug() << "calculatedHash = " << calculatedHash. toHex();

    QByteArray requiredHash = QByteArray::fromHex("40321f4add04b11ddce4c0f1b555761e11ac7383de911edf1efabb0a379bfe39");
    if(calculatedHash != requiredHash){
        QMessageBox::critical(nullptr, "Фнимание!","Обнаружена модификация приложения!");
        return -1;
    }
    MainWindow w;
    w.show();
    return a.exec();
}
