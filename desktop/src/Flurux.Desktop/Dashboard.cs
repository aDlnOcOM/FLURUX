using System.ComponentModel;
using System.IO;
using System.Text.Json;

namespace Flurux.Desktop;

internal sealed record CoreCheck(string Name, string Value, string State = "waiting");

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
    public string Button => busy ? "Ожидание…" : Running ? "Отменить" :
        online && current?.OperationId == null ? "Проверить" : "Повторить";

    public CoreCheck[] Checks
    {
        get
        {
            var items = new CoreCheck[] {
                new("Связь с ядром", online ? "На связи" : busy ? "Подключение" : "Нет связи",
                    online ? "ok" : busy ? "active" : "error"),
                new("Запуск процесса", "Ожидание"),
                new("Ответы процесса", "Ожидание"),
                new("Завершение", "Ожидание")
            };
            if (!online || current?.OperationId == null) return items;
            if (current.ReasonId == "spawn_failed")
            {
                items[1] = new("Запуск процесса", Result, "error");
                return items;
            }
            items[1] = new("Запуск процесса", "Запущен", "ok");
            bool complete = current.Step == 4;
            items[2] = new("Ответы процесса", Stage, complete ? "ok" : Running ? "active" :
                current.Status == "cancelled" ? "waiting" : "error");
            if (Running && !complete) return items;
            items[3] = new("Завершение", Result, current.Status switch
            {
                "running" => "active",
                "succeeded" => "ok",
                "cancelled" => "waiting",
                _ => "error"
            });
            return items;
        }
    }

    public string Outcome => failure ?? (current?.Status switch
    {
        "succeeded" => "Проверка пройдена",
        "failed" when current.Step == 3 && current.ExitCode == 42 => "Сбой на этапе 3 · код 42",
        "failed" when current.Step == 0 => "Сбой до первого ответа",
        "failed" => $"Сбой после этапа {current.Step}",
        "timeout" => $"Нет ответа · {Stage}",
        "cancelled" => "Проверка отменена",
        _ => Status
    });
    public string Status => !online ? busy ? "Запуск ядра" : "Связь потеряна" : current?.Status switch
    {
        "running" => "Идёт проверка",
        "succeeded" => "Проверка пройдена",
        "cancelled" => "Проверка отменена",
        "failed" => "Процесс остановлен",
        "timeout" => "Время истекло",
        _ => "Готово к проверке"
    };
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
            ? "Потеряна связь с ядром"
            : "Файл FLURUX.Core.exe не найден";
        Notify();
    }

    public Task ConnectAsync() => ExecuteAsync(true);
    public async Task ActAsync()
    {
        if (!online)
        {
            await ConnectAsync();
            if (!online || Running) return;
        }
        await ExecuteAsync(false);
    }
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
