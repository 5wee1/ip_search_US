using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace GeoLookup
{
    // Данные о стране и штате
    sealed class GeoRecord
    {
        public string CountryCode { get; }
        public string CountryName { get; }
        public string RegionCode { get; }
        public string RegionName { get; }

        public GeoRecord(string countryCode, string countryName, string regionCode, string regionName)
        {
            CountryCode = countryCode;
            CountryName = countryName;
            RegionCode = regionCode;
            RegionName = regionName;
        }

        public override string ToString()
        {
            return $"{CountryCode} ({CountryName}), {RegionCode} ({RegionName})";
        }
    }

    sealed class IPv4Range
    {
        public uint Start { get; }
        public uint End { get; }
        public GeoRecord Data { get; }

        public IPv4Range(uint start, uint end, GeoRecord data)
        {
            Start = start;
            End = end;
            Data = data;
        }
    }

    sealed class IPv6Range
    {
        public BigInteger Start { get; }
        public BigInteger End { get; }
        public GeoRecord Data { get; }

        public IPv6Range(BigInteger start, BigInteger end, GeoRecord data)
        {
            Start = start;
            End = end;
            Data = data;
        }
    }

    static class GeoDatabase
    {
        private static IPv4Range[] _ipv4Ranges = Array.Empty<IPv4Range>();
        private static IPv6Range[] _ipv6Ranges = Array.Empty<IPv6Range>();

        public static void Load(string csvPath)
        {
            if (!File.Exists(csvPath))
                throw new FileNotFoundException("Не найден файл базы", csvPath);

            var ipv4List = new List<IPv4Range>();
            var ipv6List = new List<IPv6Range>();

            foreach (var line in File.ReadLines(csvPath))
            {
                if (string.IsNullOrWhiteSpace(line))
                    continue;
                if (line[0] == '#')
                    continue;

                // Формат geo-US.csv:
                // 0: network (CIDR)
                // 1: continent_code
                // 2: continent_name
                // 3: country_code
                // 4: country_name
                // 5: region_code (state)
                // 6: region_name (state name)
                // 7..: city и прочее
                var parts = line.Split(',');
                if (parts.Length < 7)
                    continue;

                string network = parts[0].Trim(); // CIDR
                string countryCode = parts[3].Trim();
                string countryName = parts[4].Trim();
                string regionCode = parts[5].Trim();
                string regionName = parts[6].Trim();

                var record = new GeoRecord(countryCode, countryName, regionCode, regionName);

                bool isIPv6 = network.Contains(':');

                if (!TryParseCidr(network, isIPv6, record, ipv4List, ipv6List))
                    continue;
            }

            ipv4List.Sort((a, b) => a.Start.CompareTo(b.Start));
            ipv6List.Sort((a, b) => a.Start.CompareTo(b.Start));

            _ipv4Ranges = ipv4List.ToArray();
            _ipv6Ranges = ipv6List.ToArray();
        }

        private static bool TryParseCidr(
            string cidr,
            bool isIPv6,
            GeoRecord record,
            List<IPv4Range> ipv4List,
            List<IPv6Range> ipv6List)
        {
            var parts = cidr.Split('/');
            if (parts.Length != 2)
                return false;

            string ipStr = parts[0];
            if (!int.TryParse(parts[1], out int prefixLength))
                return false;

            if (!IPAddress.TryParse(ipStr, out var ip))
                return false;

            if (!isIPv6 && ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            if (!isIPv6 && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                // IPv4
                CidrToRangeIPv4(ip, prefixLength, out uint start, out uint end);
                ipv4List.Add(new IPv4Range(start, end, record));
                return true;
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                // IPv6
                CidrToRangeIPv6(ip, prefixLength, out BigInteger start, out BigInteger end);
                ipv6List.Add(new IPv6Range(start, end, record));
                return true;
            }

            return false;
        }

        private static void CidrToRangeIPv4(IPAddress ip, int prefix, out uint start, out uint end)
        {
            if (prefix < 0 || prefix > 32)
                throw new ArgumentOutOfRangeException(nameof(prefix));

            uint ipVal = IPv4ToUInt32(ip);

            uint mask = prefix == 0
                ? 0u
                : uint.MaxValue << (32 - prefix);

            start = ipVal & mask;
            uint hostMask = ~mask;
            end = start + hostMask;
        }

        private static void CidrToRangeIPv6(IPAddress ip, int prefix, out BigInteger start, out BigInteger end)
        {
            if (prefix < 0 || prefix > 128)
                throw new ArgumentOutOfRangeException(nameof(prefix));

            BigInteger value = IPv6ToBigInteger(ip);
            int suffixBits = 128 - prefix;

            if (suffixBits == 0)
            {
                start = value;
                end = value;
                return;
            }

            BigInteger network = (value >> suffixBits) << suffixBits;
            BigInteger hostMask = (BigInteger.One << suffixBits) - BigInteger.One;

            start = network;
            end = network + hostMask;
        }

        public static GeoRecord? Lookup(string ipString)
        {
            if (!IPAddress.TryParse(ipString, out var ip))
                return null;

            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                uint value = IPv4ToUInt32(ip);
                return LookupIPv4(value);
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                BigInteger value = IPv6ToBigInteger(ip);
                return LookupIPv6(value);
            }

            return null;
        }

        private static GeoRecord? LookupIPv4(uint value)
        {
            var ranges = _ipv4Ranges;
            int lo = 0;
            int hi = ranges.Length - 1;

            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) / 2);
                var r = ranges[mid];

                if (value < r.Start)
                {
                    hi = mid - 1;
                }
                else if (value > r.End)
                {
                    lo = mid + 1;
                }
                else
                {
                    return r.Data;
                }
            }

            return null;
        }

        private static GeoRecord? LookupIPv6(BigInteger value)
        {
            var ranges = _ipv6Ranges;
            int lo = 0;
            int hi = ranges.Length - 1;

            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) / 2);
                var r = ranges[mid];

                if (value < r.Start)
                {
                    hi = mid - 1;
                }
                else if (value > r.End)
                {
                    lo = mid + 1;
                }
                else
                {
                    return r.Data;
                }
            }

            return null;
        }

        private static uint IPv4ToUInt32(IPAddress ip)
        {
            var bytes = ip.GetAddressBytes();
            if (BitConverter.IsLittleEndian)
                Array.Reverse(bytes);
            return BitConverter.ToUInt32(bytes, 0);
        }

        private static BigInteger IPv6ToBigInteger(IPAddress ip)
        {
            var bytes = ip.GetAddressBytes(); // 16 байт
            Array.Reverse(bytes);            // BigInteger ждёт little-endian
            var extended = new byte[bytes.Length + 1];
            Array.Copy(bytes, 0, extended, 0, bytes.Length);
            return new BigInteger(extended);
        }
    }

    class Program
    {
        static void Main(string[] args)
        {
            try
            {
                // baseDir = bin\Debug\net8.0
                string baseDir = AppContext.BaseDirectory;

                // projectRoot = папка с .csproj (три раза вверх)
                string projectRoot = Path.GetFullPath(
                    Path.Combine(baseDir, "..", "..", ".."));

                // CSV по умолчанию ищем в <projectRoot>\data\geo-US.csv
                string defaultCsvPath = Path.Combine(projectRoot, "data", "geo-US.csv");

                // Можно переопределить путь аргументом
                string csvPath = args.Length > 0 ? args[0] : defaultCsvPath;

                Console.WriteLine("Загрузка базы geo-US...");
                Console.WriteLine("Путь к базе: " + csvPath);
                Console.WriteLine();

                GeoDatabase.Load(csvPath);
                Console.WriteLine("База загружена. Введите IP (IPv4 или IPv6), пустая строка — выход.");
                Console.WriteLine();

                long totalTicks = 0;
                long queryCount = 0;

                while (true)
                {
                    Console.Write("IP: ");
                    string? input = Console.ReadLine();

                    if (string.IsNullOrWhiteSpace(input))
                        break;

                    input = input.Trim();

                    var sw = Stopwatch.StartNew();
                    var info = GeoDatabase.Lookup(input);
                    sw.Stop();

                    queryCount++;
                    totalTicks += sw.ElapsedTicks;

                    if (info == null)
                    {
                        Console.WriteLine("  -> Нет данных для этого IP.");
                    }
                    else
                    {
                        Console.WriteLine($"  -> Country: {info.CountryCode} ({info.CountryName})");
                        Console.WriteLine($"     State:   {info.RegionCode} ({info.RegionName})");
                    }

                    Console.WriteLine($"  Время поиска: {sw.Elapsed.TotalMilliseconds:F4} мс ({sw.ElapsedTicks} тиков)");
                    Console.WriteLine();
                }

                if (queryCount > 0)
                {
                    double avgTicks = (double)totalTicks / queryCount;
                    double tickFrequency = Stopwatch.Frequency; // тиков в секунду
                    double avgMs = (avgTicks / tickFrequency) * 1000.0;

                    Console.WriteLine($"Всего запросов: {queryCount}");
                    Console.WriteLine($"Среднее время поиска: {avgMs:F4} мс");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка: " + ex.Message);
            }
        }
    }
}
