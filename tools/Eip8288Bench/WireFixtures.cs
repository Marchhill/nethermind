// SPDX-FileCopyrightText: 2026 Demerzel Solutions Limited
// SPDX-License-Identifier: LGPL-3.0-only

using System.Buffers.Binary;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Nethermind.Consensus.ProofAggregation;
using Nethermind.Core;
using Nethermind.Core.Crypto;
using Nethermind.Crypto;
using Nethermind.Int256;
using Nethermind.Network.P2P.Subprotocols.Eth.V75;
using Nethermind.Serialization.Rlp;

namespace Nethermind.Tools.Eip8288Bench;

/// <summary>Writes the genesis and proof wrapper fixtures of go-ethereum's <c>eth/75</c> and <c>eth/76</c> devp2p test suites
/// (<c>cmd/devp2p/internal/ethtest/testdata/eip8288</c>), which cannot sign leanSPHINCS claims or prove aggregates themselves.</summary>
/// <remarks>Every transaction comes from its own funded account at nonce 0. Wrappers of more than 17 transactions share one
/// dependency, so their announcements carry no inline metadata; single-transaction wrappers exercise inline metadata. Per
/// transaction the file lists the EIP-8437 metadata fields, so the suite never decodes a frame transaction.</remarks>
internal static class WireFixtures
{
    private const ulong ChainId = 82880;
    private const ulong GenesisTimestamp = 1_767_225_600;
    private const int SharedTransactions = 18;
    private const byte UnknownScheme = 0x12;

    private static readonly string[] SystemContracts =
    [
        "000f3df6d732807ef1319fb7b8bb8522d0beac02",
        "0000f90827f1c53a10cb7a02335b175320002935",
        "00000961ef480eb55e80d19ad83579a64c007002",
        "0000bbddc7ce488642fb579f8b00f3a590007251",
    ];

    private static int _nextAccount;

    private static PrivateKey Account(int index)
    {
        ReadOnlySpan<byte> tag = "eip8288-devp2p-fixture-v1"u8;
        Span<byte> seed = stackalloc byte[tag.Length + sizeof(int)];
        tag.CopyTo(seed);
        BinaryPrimitives.WriteInt32BigEndian(seed[tag.Length..], index);
        return new PrivateKey(ValueKeccak.Compute(seed).ToByteArray());
    }

    public static int Execute(Options options)
    {
        string outDir = options.Path("out", "eip8288-fixtures");
        Directory.CreateDirectory(outDir);
        int shared = options.Int("shared", 16);
        int single = options.Int("single", 4);
        int unknown = options.Int("unknown-scheme", 1);
        int aggregates = options.Int("aggregates", 4);
        NativeLeanProofVerifier.Instance.EnsureAvailable();
        SignaturePool pool = SignaturePool.LoadOrCreate(options.Path("pool", Path.Combine(outDir, "signatures.bin")),
            shared + single + unknown + aggregates, Environment.ProcessorCount);
        int nextClaim = 0;

        JsonArray direct = [], inline = [], unknownScheme = [], recursive = [];
        for (int i = 0; i < shared; i++) direct.Add(Describe(Direct(pool, nextClaim++, SharedTransactions)));
        for (int i = 0; i < single; i++) inline.Add(Describe(Direct(pool, nextClaim++, 1)));
        for (int i = 0; i < unknown; i++)
        {
            FrameDependency dependency = new(UnknownScheme, pool.Records[nextClaim].Message, pool.Key);
            unknownScheme.Add(Describe(Wrapper(MempoolWrapper.ModeDirect, dependency, pool.Records[nextClaim++].Witness, SharedTransactions)));
        }
        for (int i = 0; i < aggregates; i++) recursive.Add(Describe(Aggregate(pool, nextClaim++)));

        JsonObject fixtures = new()
        {
            ["chainId"] = ChainId,
            ["direct"] = direct,
            ["inline"] = inline,
            ["unknownScheme"] = unknownScheme,
            ["recursive"] = recursive,
        };
        File.WriteAllText(Path.Combine(outDir, "fixtures.json"), fixtures.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
        WriteGenesis(Path.Combine(outDir, "genesis.json"), options.Optional("system-contracts"));
        return 0;
    }

    /// <summary>Writes the raw real-proof vectors of the EIP-8437 and EIP-8518 assets with the native verifier's verdicts and
    /// the verifier they were produced under; the assets' <c>check_vectors.py --compose</c> derives hashes, hints and announcements.</summary>
    /// <remarks>A mutation flips one byte inside the proof content, the wrapper's last field, so the mutated wrapper stays well
    /// formed and fails proof verification only. The second aggregate proves the same dependency of the same transactions as the
    /// first with different proof bytes.</remarks>
    public static int ExecuteEipVectors(Options options)
    {
        string outDir = options.Path("out", "eip8288-eip-vectors");
        Directory.CreateDirectory(outDir);
        NativeLeanProofVerifier verifier = NativeLeanProofVerifier.Instance;
        verifier.EnsureAvailable();
        SignaturePool pool = SignaturePool.LoadOrCreate(options.Path("pool", Path.Combine(outDir, "signatures.bin")), 4, Environment.ProcessorCount);
        const int transactions = 2;

        FrameDependency direct = pool.Dependency(0);
        byte[] witness = pool.Records[0].Witness;
        byte[] mode0 = Wrapper(MempoolWrapper.ModeDirect, direct, witness, Transactions(direct, transactions, keyedNonce: false));
        (byte[] mode0Flipped, JsonObject mode0Flip) = Mutation(mode0, witness.Length);

        FrameDependency unknown = new(UnknownScheme, pool.Records[1].Message, pool.Key);
        byte[] unknownScheme = Wrapper(MempoolWrapper.ModeDirect, unknown, pool.Records[1].Witness, Transactions(unknown, transactions, keyedNonce: false));

        FrameDependency recursive = pool.Dependency(2);
        List<FrameDependency> deps = [recursive];
        ValueHash256 depsHash = Eip8288Dependencies.ComputeDepsHash(deps);
        AggregationInput input = new() { Deps = deps, Witnesses = [pool.Records[2].Witness] };
        byte[] first = DependencyProofAggregator.Prove(input, new DependencyProofCache(verifier), Eip8288Verifier.Pinned, in depsHash);
        // The prover is deterministic and returns a child proving exactly the requested set as is, so the second aggregate
        // folds a proof of a superset and discards the extra dependency.
        List<FrameDependency> superset = [recursive, pool.Dependency(3)];
        ValueHash256 supersetHash = Eip8288Dependencies.ComputeDepsHash(superset);
        byte[] child = DependencyProofAggregator.Prove(new AggregationInput { Deps = superset, Witnesses = [pool.Records[2].Witness, pool.Records[3].Witness] },
            new DependencyProofCache(verifier), Eip8288Verifier.Pinned, in supersetHash);
        byte[] second = verifier.ProveDependencyProof(in depsHash, Eip8288Constants.AggregatedVk,
            new AggregationInput { RecursiveProofs = [new RecursiveProofInput(superset, child)], Discards = [superset[1]] });
        Require(!first.AsSpan().SequenceEqual(second), "the prover returned identical aggregates");
        List<Transaction> aggregated = Transactions(recursive, transactions, keyedNonce: false);
        byte[] mode1 = Wrapper(MempoolWrapper.ModeRecursive, recursive, first, aggregated);
        byte[] sameCoverage = Wrapper(MempoolWrapper.ModeRecursive, recursive, second, aggregated);
        (byte[] mode1Corrupted, JsonObject mode1Flip) = Mutation(mode1, first.Length);

        JsonObject vectors = new()
        {
            ["chainId"] = ChainId,
            ["verifier"] = Verifier(pool.Key),
            ["eip8437"] = new JsonArray
            {
                Vector("mode0", mode0, true, verifier),
                Vector("mode0-flipped-witness", mode0Flipped, false, verifier, mode0Flip),
                Vector("mode0-unknown-scheme", unknownScheme, false, verifier),
            },
            ["eip8518"] = new JsonArray
            {
                Vector("mode1", mode1, true, verifier),
                Vector("mode1-corrupted-proof", mode1Corrupted, false, verifier, mode1Flip),
                Vector("mode1-same-coverage", sameCoverage, true, verifier),
            },
        };
        File.WriteAllText(Path.Combine(outDir, "eip-vectors.json"), vectors.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
        return 0;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static MempoolWrapper Decode(byte[] wrapper)
    {
        RlpReader reader = new(wrapper);
        MempoolWrapper decoded = MempoolWrapperDecoder.Instance.Decode(ref reader)!;
        reader.Check(wrapper.Length);
        return decoded;
    }

    /// <summary>Flips the middle byte of the proof content ending <paramref name="wrapper"/>.</summary>
    private static (byte[] Wrapper, JsonObject Mutation) Mutation(byte[] wrapper, int proofLength)
    {
        int offset = wrapper.Length - proofLength + proofLength / 2;
        byte[] mutated = (byte[])wrapper.Clone();
        mutated[offset] ^= 1;
        return (mutated, new JsonObject { ["offset"] = offset, ["xor"] = 1 });
    }

    /// <summary>A vector whose wrapper decodes and validates under the pinned verifier exactly as <paramref name="valid"/> says;
    /// a mutated one is written as its mutation of the previous vector.</summary>
    private static JsonObject Vector(string name, byte[] wrapper, bool valid, NativeLeanProofVerifier verifier, JsonObject? mutation = null)
    {
        bool validated = MempoolWrapperValidator.Validate(Decode(wrapper), verifier, Eip8288Verifier.Pinned, out string? error);
        Require(validated == valid, $"{name}: validation returned {validated} ({error})");
        JsonObject vector = new() { ["name"] = name };
        if (mutation is null) vector["wrapper"] = "0x" + Hex(wrapper);
        else vector["mutation"] = mutation;
        vector["valid"] = valid;
        vector["error"] = error;
        return vector;
    }

    /// <summary>The verifier the vectors were checked under: the pinned keys and the native backend package and binary.</summary>
    private static JsonObject Verifier(ValueHash256 leanSphincsKey)
    {
        JsonObject backend = new()
        {
            ["abi"] = NativeLeanProofVerifier.AbiVersion,
            ["rid"] = System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier,
        };
        string? depsFile = (AppContext.GetData("APP_CONTEXT_DEPS_FILES") as string)?.Split(';')[0];
        if (depsFile is not null && JsonNode.Parse(File.ReadAllText(depsFile))?["libraries"] is JsonObject libraries)
            foreach ((string key, JsonNode? value) in libraries)
                if (key.StartsWith("Nethermind.Crypto.Lean/", StringComparison.Ordinal))
                {
                    string version = key["Nethermind.Crypto.Lean/".Length..];
                    backend["package"] = "Nethermind.Crypto.Lean";
                    backend["version"] = version;
                    backend["sha512"] = value?["sha512"]?.GetValue<string>();
                    string nuspec = Path.Combine(Environment.GetEnvironmentVariable("NUGET_PACKAGES")
                        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages"),
                        "nethermind.crypto.lean", version, "nethermind.crypto.lean.nuspec");
                    if (File.Exists(nuspec)
                        && System.Text.RegularExpressions.Regex.Match(File.ReadAllText(nuspec), "<repository[^>]*url=\"([^\"]+)\"[^>]*commit=\"([0-9a-f]+)\"") is { Success: true } match)
                    {
                        backend["repository"] = match.Groups[1].Value;
                        backend["commit"] = match.Groups[2].Value;
                    }
                }
        string? library = Directory.GetFiles(AppContext.BaseDirectory, "libnethermind_lean.so", SearchOption.AllDirectories).FirstOrDefault();
        if (library is not null) backend["librarySha256"] = "0x" + Hex(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(library)));
        return new JsonObject
        {
            ["aggregatedVk"] = "0x" + Hex(Eip8288Constants.AggregatedVk),
            ["leanSphincsPublicKey"] = "0x" + Hex(leanSphincsKey.Bytes),
            ["leanSphincsWitnessBytes"] = Eip8288Constants.LeanSphincsWitnessBytes,
            ["backend"] = backend,
        };
    }

    private static byte[] Direct(SignaturePool pool, int claim, int transactions) =>
        Wrapper(MempoolWrapper.ModeDirect, pool.Dependency(claim), pool.Records[claim].Witness, transactions);

    /// <summary>A mode-1 wrapper whose recursive proof covers one leanSPHINCS claim shared by its transactions.</summary>
    private static byte[] Aggregate(SignaturePool pool, int claim)
    {
        FrameDependency dependency = pool.Dependency(claim);
        List<FrameDependency> deps = [dependency];
        ValueHash256 depsHash = Eip8288Dependencies.ComputeDepsHash(deps);
        AggregationInput input = new() { Deps = deps, Witnesses = [pool.Records[claim].Witness] };
        byte[] proof = DependencyProofAggregator.Prove(input, new DependencyProofCache(NativeLeanProofVerifier.Instance), Eip8288Verifier.Pinned, in depsHash);
        if (!NativeLeanProofVerifier.Instance.VerifyDependencyProof(in depsHash, Eip8288Constants.AggregatedVk, proof))
            throw new InvalidOperationException("the aggregate does not verify");
        return Wrapper(MempoolWrapper.ModeRecursive, dependency, proof, SharedTransactions);
    }

    private static byte[] Wrapper(byte mode, FrameDependency dependency, byte[] proof, int count) =>
        Wrapper(mode, dependency, proof, Transactions(dependency, count, keyedNonce: true));

    /// <param name="keyedNonce">Whether the transactions carry EIP-8250's empty nonce-key list, which plain EIP-8141 payloads omit.</param>
    private static List<Transaction> Transactions(FrameDependency dependency, int count, bool keyedNonce)
    {
        List<Transaction> transactions = [];
        for (int t = 0; t < count; t++) transactions.Add(Transaction(Account(_nextAccount++), dependency, keyedNonce));
        transactions.Sort((a, b) => a.Hash!.Bytes.SequenceCompareTo(b.Hash!.Bytes));
        return transactions;
    }

    private static byte[] Wrapper(byte mode, FrameDependency dependency, byte[] proof, List<Transaction> transactions)
    {
        List<FrameDependency> deps = [dependency];
        MempoolWrapper wrapper = mode == MempoolWrapper.ModeDirect
            ? new() { Transactions = transactions, Mode = mode, Deps = deps, Proofs = [proof] }
            : new()
            {
                Transactions = transactions,
                Mode = mode,
                Deps = deps,
                RecursiveStark = new RecursiveStark(proof, new Hash256(Eip8288Dependencies.ComputeDepsHash(deps)))
            };
        return MempoolWrapperDecoder.Instance.Encode(wrapper).Bytes;
    }

    private static Transaction Transaction(PrivateKey key, FrameDependency dependency, bool keyedNonce)
    {
        ulong dependencyGas = dependency.Scheme == Eip8288Constants.LeanSphincsScheme
            ? Eip8288Constants.LeanSphincsVerificationGas
            : Eip8288Constants.LeanStarkVerificationGas;
        TxFrame[] frames =
        [
            new(FrameMode.Verify, FrameFlags.ApproveExecutionAndPayment, null, 100_000, UInt256.Zero, default),
            new(FrameMode.DepVerify, FrameFlags.None, null, dependencyGas, UInt256.Zero, Eip8288Dependencies.Serialize([dependency])),
        ];
        Transaction transaction = new()
        {
            Type = TxType.FrameTx,
            ChainId = ChainId,
            SenderAddress = key.Address,
            NonceKeys = keyedNonce ? [] : null,
            Frames = frames,
            GasLimit = FrameTxValidation.TotalGasLimit(frames),
            GasPrice = 1_000_000_000,
            DecodedMaxFeePerGas = 100_000_000_000,
            MaxFee = 1_000_000_000_000_000_000,
        };
        transaction.FrameSignatures = [new TxFrameSignature(TxFrameSignature.SchemeSecp256k1, key.Address, default,
            new byte[TxFrameSignature.Secp256k1SignatureLength])];
        Signature signature = new Ecdsa().Sign(key, FrameTxSigHash.ComputeValue(transaction));
        byte[] raw = new byte[TxFrameSignature.Secp256k1SignatureLength];
        raw[0] = signature.RecoveryId;
        signature.Bytes.CopyTo(raw.AsSpan(1));
        transaction.FrameSignatures = [new TxFrameSignature(TxFrameSignature.SchemeSecp256k1, key.Address, default, raw)];
        transaction.Hash = transaction.CalculateHash();
        return transaction;
    }

    /// <summary>The wrapper with, per transaction in wrapper order, the EIP-8437 metadata fields <c>txsize</c>, <c>txhash</c>,
    /// <c>txsource</c>, <c>txfees</c> and <c>txgas</c>.</summary>
    /// <remarks>Values come from the reference metadata reader, which also yields type and nonce lists the current EIP no longer
    /// carries; those are skipped here.</remarks>
    private static JsonObject Describe(byte[] wrapper)
    {
        Eth75RlpReader outer = new(WrapperMetadata.Of(wrapper).Encoded);
        Eth75RlpReader fields = outer.ReadList();
        fields.ReadBytes();
        Eth75RlpReader sizes = fields.ReadList(), hashes = fields.ReadList(), sources = fields.ReadList();
        fields.ReadList();
        Eth75RlpReader fees = fields.ReadList(), gas = fields.ReadList();
        JsonArray transactions = [];
        while (hashes.HasMore)
        {
            JsonArray feeList = [];
            Eth75RlpReader fee = fees.ReadList();
            while (fee.HasMore) feeList.Add(Quantity(fee.ReadInteger(32)));
            transactions.Add(new JsonObject
            {
                ["size"] = sizes.ReadUInt64(),
                ["hash"] = "0x" + Hex(hashes.ReadHash().Bytes),
                ["source"] = "0x" + Hex(sources.ReadBytes()),
                ["fees"] = feeList,
                ["gas"] = gas.ReadUInt64(),
            });
        }
        return new JsonObject { ["wrapper"] = "0x" + Hex(wrapper), ["transactions"] = transactions };
    }

    private static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(bytes);

    /// <summary>A canonical big-endian integer as a <c>0x</c>-prefixed quantity.</summary>
    private static string Quantity(ReadOnlySpan<byte> bytes) => bytes.IsEmpty ? "0x0" : "0x" + Hex(bytes).TrimStart('0');

    /// <summary>Forks through Osaka and the EIP-8288 prototype at genesis, every fixture sender funded.</summary>
    /// <param name="systemContracts">A genesis whose EIP-4788, EIP-2935, EIP-7002 and EIP-7251 system contracts are copied.</param>
    private static void WriteGenesis(string path, string? systemContracts)
    {
        JsonObject alloc = [];
        if (systemContracts is not null)
        {
            JsonObject template = JsonNode.Parse(File.ReadAllText(systemContracts))!["alloc"]!.AsObject();
            foreach (string address in SystemContracts) alloc["0x" + address] = template[address]!.DeepClone();
        }
        for (int i = 0; i < _nextAccount; i++) alloc[Account(i).Address.ToString()] = new JsonObject { ["balance"] = "0x56bc75e2d63100000" };
        JsonObject genesis = new()
        {
            ["config"] = new JsonObject
            {
                ["chainId"] = ChainId,
                ["homesteadBlock"] = 0,
                ["eip150Block"] = 0,
                ["eip155Block"] = 0,
                ["eip158Block"] = 0,
                ["byzantiumBlock"] = 0,
                ["constantinopleBlock"] = 0,
                ["petersburgBlock"] = 0,
                ["istanbulBlock"] = 0,
                ["berlinBlock"] = 0,
                ["londonBlock"] = 0,
                ["mergeNetsplitBlock"] = 0,
                ["terminalTotalDifficulty"] = 0,
                ["shanghaiTime"] = 0,
                ["cancunTime"] = 0,
                ["pragueTime"] = 0,
                ["osakaTime"] = 0,
                ["eip8288PrototypeTime"] = 0,
                ["depositContractAddress"] = "0x00000000219ab540356cbb839cbe05303d7705fa",
                ["blobSchedule"] = new JsonObject
                {
                    ["cancun"] = new JsonObject { ["target"] = 3, ["max"] = 6, ["baseFeeUpdateFraction"] = 3338477 },
                    ["prague"] = new JsonObject { ["target"] = 6, ["max"] = 9, ["baseFeeUpdateFraction"] = 5007716 },
                    ["osaka"] = new JsonObject { ["target"] = 6, ["max"] = 9, ["baseFeeUpdateFraction"] = 5007716 },
                },
            },
            ["nonce"] = "0x0",
            ["timestamp"] = "0x" + GenesisTimestamp.ToString("x", CultureInfo.InvariantCulture),
            ["extraData"] = "0x",
            ["gasLimit"] = "0x2255100",
            ["difficulty"] = "0x0",
            ["mixHash"] = "0x" + new string('0', 64),
            ["coinbase"] = "0x" + new string('0', 40),
            ["baseFeePerGas"] = "0x3b9aca00",
            ["alloc"] = alloc,
        };
        File.WriteAllText(path, genesis.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
    }
}
