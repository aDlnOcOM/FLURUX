namespace Flurux.Desktop;

internal sealed record EditorPrompt(int Id, string Title, string Text, string Kind, bool Error);
internal sealed record PromptEnvelope(EditorPrompt Prompt);
internal sealed record EditorPage(string Key, string Title, string Path, EditorNode Content);

// A closed vocabulary of fields. Captions are always plain text, never loaded as XAML.
internal sealed class EditorNode
{
    public string Kind { get; init; } = "";
    public int Id { get; init; }
    public string Name { get; init; } = "";
    public string Text { get; init; } = "";
    public string Style { get; init; } = "";
    public bool Checked { get; init; }
    public bool Disabled { get; init; }
    public bool Readonly { get; init; }
    public bool Filled { get; init; }
    public int Index { get; init; } = -1;
    public int SelectStart { get; init; } = -1;
    public int SelectLength { get; init; }
    public string[] Choices { get; init; } = [];
    public string[][] Rows { get; init; } = [];
    public EditorNode[] Items { get; init; } = [];

    public bool SameLayout(EditorNode other) =>
        Kind == other.Kind && Id == other.Id && Style == other.Style &&
        (Kind is not ("tabs" or "table" or "menu") || Choices.SequenceEqual(other.Choices)) &&
        Items.Length == other.Items.Length && Items.Zip(other.Items).All(pair => pair.First.SameLayout(pair.Second));
}
