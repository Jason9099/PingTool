using System.IO;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using PingTool.Models;

namespace PingTool.Services;

public sealed class JsonStorageService
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public string StorageDirectory { get; }
    public string FavoritesFilePath => Path.Combine(StorageDirectory, "favorites.json");
    public string SettingsFilePath => Path.Combine(StorageDirectory, "settings.json");

    public JsonStorageService(string? customDirectory = null)
    {
        StorageDirectory = ResolveWritableDirectory(customDirectory);
    }

    public List<FavoriteItem> LoadFavorites()
    {
        try
        {
            if (File.Exists(FavoritesFilePath))
            {
                string json = File.ReadAllText(FavoritesFilePath);
                var items = JsonSerializer.Deserialize<List<FavoriteItem>>(json, SerializerOptions);
                if (items is not null)
                {
                    return items;
                }
            }
        }
        catch
        {
            // Fall back to defaults on corrupted file
        }

        var defaults = CreateDefaultFavorites();
        SaveFavorites(defaults);
        return defaults;
    }

    public void SaveFavorites(IEnumerable<FavoriteItem> items)
    {
        try
        {
            Directory.CreateDirectory(StorageDirectory);
            string json = JsonSerializer.Serialize(items.ToList(), SerializerOptions);
            File.WriteAllText(FavoritesFilePath, json);
        }
        catch
        {
            // Ignore transient IO failures
        }
    }

    public AppSettings LoadSettings()
    {
        try
        {
            if (File.Exists(SettingsFilePath))
            {
                string json = File.ReadAllText(SettingsFilePath);
                var settings = JsonSerializer.Deserialize<AppSettings>(json, SerializerOptions);
                if (settings is not null)
                {
                    return settings;
                }
            }
        }
        catch
        {
            // Fall back to default settings
        }

        var defaults = new AppSettings();
        SaveSettings(defaults);
        return defaults;
    }

    public void SaveSettings(AppSettings settings)
    {
        try
        {
            Directory.CreateDirectory(StorageDirectory);
            string json = JsonSerializer.Serialize(settings, SerializerOptions);
            File.WriteAllText(SettingsFilePath, json);
        }
        catch
        {
            // Ignore transient IO failures
        }
    }

    public static List<FavoriteItem> CreateDefaultFavorites() =>
    [
        new FavoriteItem
        {
            Name = "本机回环 (双栈)",
            Host = "localhost",
            PreferredMode = ProtocolMode.Both
        },
        new FavoriteItem
        {
            Name = "阿里公共 DNS",
            Host = "dns.alidns.com",
            PreferredMode = ProtocolMode.Both
        },
        new FavoriteItem
        {
            Name = "腾讯公共 DNS",
            Host = "119.29.29.29",
            PreferredMode = ProtocolMode.IPv4
        },
        new FavoriteItem
        {
            Name = "Cloudflare DNS",
            Host = "one.one.one.one",
            PreferredMode = ProtocolMode.Both
        },
        new FavoriteItem
        {
            Name = "Google DNS",
            Host = "dns.google",
            PreferredMode = ProtocolMode.Both
        }
    ];

    private static string ResolveWritableDirectory(string? customDirectory)
    {
        if (!string.IsNullOrWhiteSpace(customDirectory))
        {
            Directory.CreateDirectory(customDirectory);
            return customDirectory;
        }

        string baseDir = AppContext.BaseDirectory;
        try
        {
            string probePath = Path.Combine(baseDir, $".write_test_{Guid.NewGuid():N}");
            File.WriteAllText(probePath, string.Empty);
            File.Delete(probePath);
            return baseDir;
        }
        catch
        {
            string localAppData = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "PingTool");
            Directory.CreateDirectory(localAppData);
            return localAppData;
        }
    }
}
