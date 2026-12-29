using System.Security.Cryptography;
using System.Text;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Columns;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Diagnosers;
using BenchmarkDotNet.Exporters;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Loggers;
using BenchmarkDotNet.Reports;
using BenchmarkDotNet.Running;
using CodeToClarity.ApiKeyAuth.Benchmarks;

var config = ManualConfig.CreateEmpty()
    .WithOptions(ConfigOptions.DisableOptimizationsValidator)
    .AddLogger(NullLogger.Instance)
    .AddJob(Job.ShortRun)
    .AddColumnProvider(DefaultColumnProviders.Instance);

Summary summary = BenchmarkRunner.Run<TimingComparisonBenchmark>(config);

if (args.Contains("--summary"))
{
    Console.WriteLine();
}

MarkdownExporter.Console.ExportToLog(summary, ConsoleLogger.Default);

namespace CodeToClarity.ApiKeyAuth.Benchmarks
{
    [ShortRunJob]
    public class TimingComparisonBenchmark
    {
        private string _storedHashHex = null!;
        private string _firstCharMismatch = null!;
        private string _lastCharMismatch = null!;

        private byte[] _storedBytes = null!;
        private byte[] _firstCharBytes = null!;
        private byte[] _lastCharBytes = null!;

        [GlobalSetup]
        public void Setup()
        {
            _storedHashHex = Convert.ToHexStringLower(SHA256.HashData("cc_live_benchmark_seed_key_076"u8));
            char flippedFirst = _storedHashHex[0] == 'a' ? 'b' : 'a';
            char flippedLast = _storedHashHex[^1] == 'a' ? 'b' : 'a';

            _firstCharMismatch = $"{flippedFirst}{_storedHashHex[1..]}";
            _lastCharMismatch = $"{_storedHashHex[..^1]}{flippedLast}";

            _storedBytes = Encoding.UTF8.GetBytes(_storedHashHex);
            _firstCharBytes = Encoding.UTF8.GetBytes(_firstCharMismatch);
            _lastCharBytes = Encoding.UTF8.GetBytes(_lastCharMismatch);
        }

        [Benchmark(Baseline = true)]
        public bool NaiveByteByByte_FirstCharMismatch() => EarlyExitCompare(_firstCharMismatch, _storedHashHex);

        [Benchmark]
        public bool NaiveByteByByte_LastCharMismatch() => EarlyExitCompare(_lastCharMismatch, _storedHashHex);

        [Benchmark]
        public bool FixedTimeEquals_FirstCharMismatch() => CryptographicOperations.FixedTimeEquals(_firstCharBytes, _storedBytes);

        [Benchmark]
        public bool FixedTimeEquals_LastCharMismatch() => CryptographicOperations.FixedTimeEquals(_lastCharBytes, _storedBytes);

        // Sequential scalar loop illustrates exact early-exit timing side-channel behavior
        private static bool EarlyExitCompare(string candidate, string expected)
        {
            if (candidate.Length != expected.Length)
            {
                return false;
            }

            for (int i = 0; i < expected.Length; i++)
            {
                if (candidate[i] != expected[i])
                {
                    return false;
                }
            }

            return true;
        }
    }
}
