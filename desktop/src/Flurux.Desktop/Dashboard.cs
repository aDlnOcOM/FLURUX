using System.ComponentModel;
using System.IO;
using System.Text.Json;

namespace Flurux.Desktop;

internal sealed class Dashboard : INotifyPropertyChanged, IDisposable
{
    private readonly CoreClient client = new();
    private readonly string binary;
    private Snapshot? current;
    private string? failure;
    private bool busy, closing, online;
    private bool simple = true;
    private bool simulate;
    public event PropertyChangedEventHandler? PropertyChanged;
    public bool Online => online;
    public bool Running => current?.Status == "running" && online;
    public bool CanAct => !busy;
    public bool CanSelect => !busy && !Running;
    public bool CanExport => !busy && !Running && current?.OperationId != null && online;
    public bool Simulate
    {
        get => simulate;
        set { if (CanSelect) { simulate = value; Notify(); } }
    }
    public bool Simple
    {
        get => simple;
        set { if (simple == value) return; simple = value; Notify(); }
    }
    public string Mode => simple ? "Простой режим" : "Полный режим";
    public string Scenario => simulate ? "Контрольный сбой" : "Штатный запуск";
    public string Button => busy ? "Ожидание…" : !online ? "Подключить ядро" :
        Running ? "Отменить проверку" : current?.OperationId == null ? "Начать проверку" : "Повторить проверку";
    public string Link => online ? "На связи" : busy ? "Запуск…" : "Нет связи";
    public string Status => !online ? busy ? "Запуск ядра" : "Связь потеряна" : current?.Status switch
    {
        "running" => "Идёт проверка",
        "succeeded" => "Проверка пройдена",
        "cancelled" => "Проверка отменена",
        "failed" => "Процесс остановлен",
        "timeout" => "Время истекло",
        _ => "Готово к проверке"
    };
    public string Hint => failure ?? (current?.Status switch
    {
        "running" => "Ядро следит за тестовым процессом. Проверку можно отменить.",
        "succeeded" => "Процесс прошёл четыре этапа. Можно сохранить локальный отчёт.",
        "cancelled" => "Ядро остановило тестовый процесс. Проверку можно запустить снова.",
        "failed" => current.ExitCode == 42 ? "Контрольный сбой на третьем этапе. Ядро получило код 42." :
            "Не удалось выполнить проверку. Сохраните отчёт с кодом ошибки.",
        "timeout" => "Нет ответа от тестового процесса. Ядро завершило его.",
        _ => simulate ? "Процесс завершится на третьем этапе с тестовым кодом 42." :
            "Проверьте запуск и остановку тестового процесса. Настройки сети останутся прежними."
    });
    public string Stage => !online || current?.OperationId == null ? "Ожидает запуска" :
        $"{current.Step} из 4";
    public int Progress => online ? current?.Step ?? 0 : 0;
    public string Result => !online || current?.OperationId == null ? "Нет данных" : current.Status switch
    {
        "running" => "Выполняется",
        "cancelled" => "Отменено",
        "timeout" => "Тайм-аут",
        _ => "Код " + current.ExitCode
    };
    public string Revision => $"IPC  1.0     /     РЕВИЗИЯ  {current?.StateRevision ?? 0:000}";
    public Dashboard(string binary)
    {
        this.binary = binary;
        client.Changed += snapshot =>
        {
            current = snapshot;
            online = true;
            failure = snapshot.ReasonId switch
            {
                null => null,
                "busy" => "Дождитесь окончания текущей проверки.",
                "stale_operation" => "Операция уже изменилась. Проверьте её состояние.",
                "spawn_failed" => "Ядро не смогло запустить тестовый процесс.",
                _ => "Ядро отклонило запрос. Повторите подключение."
            };
            Notify();
        };
        client.Disconnected += Lost;
    }

    private void Notify() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));

    private void Lost()
    {
        if (closing) return;
        online = false;
        failure = File.Exists(binary)
            ? "Проверьте связь с ядром. Повторное подключение запросит состояние операции."
            : "Файл FLURUX.Core.exe отсутствует. Распакуйте весь комплект в одну папку.";
        Notify();
    }

    public Task ConnectAsync() => ExecuteAsync(true);
    public Task ActAsync() => ExecuteAsync(!online);
    private async Task ExecuteAsync(bool connect)
    {
        if (busy || closing) return;
        busy = true;
        failure = null;
        if (connect) online = false;
        Notify();
        try
        {
            if (connect) await client.ConnectAsync(binary);
            else if (Running) await client.CommandAsync("Operations.Cancel", new { operation_id = current!.OperationId });
            else await client.CommandAsync("Tests.Start", new { scenario = simulate ? "failure" : "success" });
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or TimeoutException or
            OperationCanceledException or Win32Exception or UnauthorizedAccessException or InvalidDataException or JsonException)
        { Lost(); }
        finally { busy = false; Notify(); }
    }

    public string Report()
    {
        if (!CanExport || current == null) throw new InvalidOperationException();
        // Only enums and numeric fields from one validated snapshot leave this process.
        return $"FLURUX 0.9.1-dev · Локальная проверка\nПротокол 1.0\n" +
            $"Результат — {Status}\nЭтапы — {Stage}\n" +
            $"Завершение — {Result}\nРевизия — {current.StateRevision}\n" +
            "Использован тестовый процесс. Сетевая доступность не измерялась.\n";
    }
    public async Task CloseAsync()
    {
        closing = true;
        try { if (!busy) await client.ShutdownAsync(); }
        catch (Exception e) when (e is IOException or InvalidOperationException or TimeoutException
            or OperationCanceledException or InvalidDataException or JsonException) { }
        finally { Dispose(); }
    }
    public void Dispose() => client.Dispose();
}
