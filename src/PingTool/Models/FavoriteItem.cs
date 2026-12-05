namespace PingTool.Models;

public sealed class FavoriteItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string Host { get; set; } = string.Empty;
    public ProtocolMode PreferredMode { get; set; } = ProtocolMode.Both;

    public string ModeBadge => PreferredMode.ToDisplayText();

    public FavoriteItem Clone() => new()
    {
        Id = Id,
        Name = Name,
        Host = Host,
        PreferredMode = PreferredMode
    };
}
