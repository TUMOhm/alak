// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Text;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Where the fields of the running kernel's structures lie, from its own description of its types (BTF). bpftrace 0.14
/// cannot read the one of a kernel newer than itself, so <see cref="KernelSensor.OlderScript"/> gets the numbers instead.
/// Format: https://docs.kernel.org/bpf/btf.html
/// </summary>
public sealed class KernelTypes
{
    public const string RunningKernel = "/sys/kernel/btf/vmlinux";

    private const int Struct = 4;
    private const int Union = 5;

    private readonly record struct Entry(uint Name, int Kind, int Members, bool Bitfields, int Of, int At);

    private readonly byte[] _data;
    private readonly int _strings;
    private readonly List<Entry> _types = [default];   // number 0 is "void"

    public KernelTypes(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        _data = data;
        try
        {
            if (BinaryPrimitives.ReadUInt16LittleEndian(data) != 0xEB9F)
            {
                throw new InvalidDataException("the kernel's type description has an unknown format");
            }

            int header = Int(4);
            _strings = header + Int(16);
            int end = header + Int(8) + Int(12);
            for (int at = header + Int(8); at < end;)
            {
                uint info = (uint)Int(at + 4);
                int kind = (int)(info >> 24 & 31), members = (int)(info & 0xffff);
                _types.Add(new Entry((uint)Int(at), kind, members, info >> 31 != 0, Int(at + 8), at + 12));
                at += 12 + kind switch
                {
                    1 or 14 or 17 => 4,                                       // integer, variable, tag on a declaration
                    3 => 12,                                                  // array
                    Struct or Union or 15 or 19 => 12 * members,              // and data section, 64-bit enumeration
                    6 or 13 => 8 * members,                                   // enumeration, function prototype
                    2 or (>= 7 and <= 12) or 16 or 18 => 0,
                    _ => throw new InvalidDataException($"the kernel's type description has an unknown kind {kind}")
                };
            }
        }
        catch (ArgumentOutOfRangeException)
        {
            throw new InvalidDataException("the kernel's type description is cut off");
        }
    }

    /// <summary>The offset in bytes of a field; each further name is a field of the structure that the one before it is.</summary>
    public int Offset(string structure, params string[] path)
    {
        for (int i = 1; i < _types.Count; i++)
        {
            if (_types[i].Kind == Struct && Is(_types[i].Name, structure) && Find(i, path) is { } offset)
            {
                return offset;
            }
        }

        throw new InvalidDataException($"this kernel has no {structure}.{string.Join('.', path)}");
    }

    private int? Find(int type, ReadOnlySpan<string> path)
    {
        while (_types[type].Kind is >= 8 and <= 11 or 18)
        {
            type = _types[type].Of;   // typedef, volatile, const, restrict, tag
        }

        Entry entry = _types[type];
        for (int i = 0; i < entry.Members && entry.Kind is Struct or Union; i++)
        {
            int member = entry.At + 12 * i;
            uint name = (uint)Int(member);
            int bits = entry.Bitfields ? Int(member + 8) & 0xffffff : Int(member + 8);
            int? inside = name == 0 ? Find(Int(member + 4), path)             // the fields of a nameless part are the structure's own
                : !Is(name, path[0]) ? null
                : path.Length == 1 ? 0 : Find(Int(member + 4), path[1..]);
            if (inside is not null)
            {
                return bits / 8 + inside;
            }
        }

        return null;
    }

    private int Int(int at) => BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(at));

    private bool Is(uint name, string text)
    {
        ReadOnlySpan<byte> rest = _data.AsSpan(_strings + (int)name);
        return rest.Length > text.Length && rest[text.Length] == 0 && rest.StartsWith(Encoding.ASCII.GetBytes(text));
    }
}
