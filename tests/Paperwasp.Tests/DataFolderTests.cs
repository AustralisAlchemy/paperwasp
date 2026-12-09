using Paperwasp.Cli;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Storage;

namespace Paperwasp.Tests;

public class DataFolderTests
{
    private const string Toml = """
        # top comment
        [forum]
        base_url = "https://www.forum.test/talk/index.php"
        username = "testuser"
        member_id = 7482

        [paths]
        data_dir = 'C:\old\data'         # where everything lives
        backup_dir = 'C:\old\backup'
        foreign_locks = []

        [limits]
        max_parse_failures = 3
        """;

    [Fact]
    public void SetString_rewrites_only_the_key_and_keeps_comments()
    {
        var s = ConfigFile.SetString(Toml, "paths", "data_dir", @"E:\new data\paperwasp");
        Assert.Contains(@"data_dir = 'E:\new data\paperwasp'", s);
        Assert.Contains("# where everything lives", s);
        Assert.Contains("# top comment", s);
        Assert.Contains(@"backup_dir = 'C:\old\backup'", s);
        Assert.Equal(Toml.Split('\n').Length, s.Split('\n').Length);
        Assert.Equal(@"E:\new data\paperwasp", AppConfig.Parse(s).Paths.DataDir);
    }

    [Fact]
    public void SetString_adds_a_missing_key_or_section_and_quotes_awkward_paths()
    {
        var noKey = ConfigFile.SetString(Toml.Replace(@"data_dir = 'C:\old\data'         # where everything lives", ""), "paths", "data_dir", @"D:\x");
        Assert.Equal(@"D:\x", AppConfig.Parse(noKey).Paths.DataDir);
        var noSection = ConfigFile.SetString(TestKit.MinimalToml, "paths", "data_dir", @"D:\it's");
        Assert.Equal(@"D:\it's", AppConfig.Parse(noSection).Paths.DataDir);
        Assert.Equal(@"'/srv/paperwasp'", ConfigFile.TomlString("/srv/paperwasp"));
    }

    [Fact]
    public void Data_dir_option_and_environment_variable_override_the_config()
    {
        using var dir = new TempDir();
        var path = dir.File("config.toml");
        File.WriteAllText(path, Toml);
        var other = dir.File("other");
        Assert.Equal(@"C:\old\data", Commands.LoadConfig(Args.Parse(["--config", path]), _ => null).Paths.DataDir);
        Assert.Equal(other, Commands.LoadConfig(Args.Parse(["--config", path]), _ => other).Paths.DataDir);
        Assert.Equal(other, Commands.LoadConfig(Args.Parse(["--config", path, "--data-dir", other]), _ => @"C:\env").Paths.DataDir);
        Assert.True(Program.OnlyGlobalOptions(["--config", path, "--data-dir", other]));
        Assert.False(Program.OnlyGlobalOptions(["--data-dir"]));
        Assert.False(Program.OnlyGlobalOptions(["stats"]));
    }

    private static Host Answering(string? line) => new() { ReadLine = () => line, HandleCtrlC = false };

    private static (int Code, string Out, string Err) Run(Host host, params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Commands.Run(args, o, e, host);
        return (code, o.ToString(), e.ToString());
    }

    [Fact]
    public void Set_data_dir_saves_the_folder_asked_for_and_enter_keeps_it()
    {
        using var dir = new TempDir();
        var path = dir.File("config.toml");
        File.WriteAllText(path, Toml);
        var (code, output, _) = Run(Answering(""), "--config", path, "set-data-dir");
        Assert.Equal(0, code);
        Assert.Contains("Unchanged.", output);
        Assert.Equal(Toml, File.ReadAllText(path));

        var target = dir.File("moved");
        (code, output, _) = Run(Answering(target), "--config", path, "set-data-dir");
        Assert.Equal(0, code);
        Assert.Contains("no archive there yet", output);
        Assert.Equal(target, AppConfig.Load(path).Paths.DataDir);
        Assert.Contains("# where everything lives", File.ReadAllText(path));
    }

    [Fact]
    public void Set_data_dir_refuses_a_relative_path_and_fixes_a_config_that_does_not_load()
    {
        using var dir = new TempDir();
        var path = dir.File("config.toml");
        File.WriteAllText(path, Toml.Replace(@"'C:\old\data'", "'relative'"));
        var (code, _, err) = Run(Answering(null), "--config", path, "set-data-dir", "also-relative");
        Assert.Equal(2, code);
        Assert.Contains("not a full path", err);
        string output;
        (code, output, _) = Run(Answering(null), "--config", path, "set-data-dir", dir.File("d"));
        Assert.Equal(0, code);
        Assert.Contains("doesn't load as it is", output);
        Assert.Equal(dir.File("d"), AppConfig.Load(path).Paths.DataDir);
    }

    [Fact]
    public void Copy_data_makes_checked_copies_that_open_as_the_same_archive_and_never_overwrites()
    {
        using var rig = new CrawlRig();
        var cfg = rig.Config;
        using (var a = new Archive(RunContext.ArchivePath(cfg)))
        {
            a.Connection.Exec("INSERT INTO work_queue (kind, url, status, created_at, updated_at) VALUES ('topic', 'u1', 'done', 'x', 'x'), ('topic', 'u2', 'pending', 'x', 'x')");
        }
        using (new RawStore(RunContext.RawPath(cfg), new Paperwasp.Sys.SecretRegistry())) { }
        var path = CliNetTests.WriteConfig(rig);
        using var dest = new TempDir();
        var target = Path.Combine(dest.Path, "copy");

        var (code, output, err) = Run(Answering(target), "--config", path, "copy-data");
        Assert.True(code == 0, err);
        Assert.Contains("quick_check ok", output);
        Assert.Contains("1 pages done, 1 queued", output);
        using (var c = Db.OpenReadOnly(Path.Combine(target, "archive.sqlite")))
            Assert.Equal(2, c.Long("SELECT count(*) FROM work_queue"));
        Assert.True(File.Exists(Path.Combine(target, "raw.sqlite")));

        (code, _, err) = Run(Answering(null), "--config", path, "copy-data", target);
        Assert.Equal(1, code);
        Assert.Contains("already exists", err);

        // the copy works as a data folder for every command
        (code, output, _) = Run(Answering(null), "--config", path, "--data-dir", target, "status");
        Assert.Equal(0, code);
    }
}
