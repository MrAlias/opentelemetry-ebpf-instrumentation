// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace OpenTelemetry.Obi;

/// <summary>Finds the methods of the application by name.</summary>
internal static class Catalog
{
    private const int MaxSymbols = 100_000;
    private const int MaxSymbolBytes = 65536;
    private const MethodImplAttributes RuntimeAsync = (MethodImplAttributes)0x2000;
    private static readonly string[] Excluded = { "System", "Microsoft", "OpenTelemetry", "netstandard", "mscorlib", "WindowsBase" };

    private static Dictionary<string, List<MethodInfo>> methods = new();
    private static int assembliesRead;

    /// <summary>Changes when the process loads code.</summary>
    public static int Version => AppDomain.CurrentDomain.GetAssemblies().Length;

    /// <summary>The methods by name. Overloads share a name.</summary>
    public static Dictionary<string, List<MethodInfo>> Methods
    {
        get
        {
            int version = Version;
            if (version != assembliesRead)
            {
                methods = Read();
                assembliesRead = version;
            }

            return methods;
        }
    }

    public static List<MethodInfo> Find(string name) => Methods.TryGetValue(name, out var found) ? found
        : throw new ArgumentException($"no loaded .NET method is named {name}");

    private static Dictionary<string, List<MethodInfo>> Read()
    {
        const BindingFlags Declared = BindingFlags.DeclaredOnly | BindingFlags.Instance | BindingFlags.Static
            | BindingFlags.Public | BindingFlags.NonPublic;
        var found = new Dictionary<string, List<MethodInfo>>();
        foreach (Type type in AppDomain.CurrentDomain.GetAssemblies().Where(IsApplication).SelectMany(Types))
        {
            try
            {
                foreach (MethodInfo method in type.GetMethods(Declared).Where(IsSupported))
                {
                    string? name = NameOf(type, method);
                    if (name == null || name.Length * 3 > MaxSymbolBytes)
                    {
                        continue;
                    }

                    if (!found.TryGetValue(name, out var overloads))
                    {
                        if (found.Count == MaxSymbols)
                        {
                            return found;
                        }

                        found[name] = overloads = new();
                    }

                    overloads.Add(method);
                }
            }
            catch (Exception)
            {
                // A type can refer to an assembly that does not exist.
            }
        }

        return found;
    }

    public static bool IsApplication(Assembly assembly)
    {
        string root = (assembly.GetName().Name ?? string.Empty).Split('.')[0];
        return !assembly.IsDynamic && !assembly.IsCollectible && !Excluded.Contains(root);
    }

    private static IEnumerable<Type> Types(Assembly assembly)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException error)
        {
            return error.Types.OfType<Type>();
        }
        catch (Exception)
        {
            return Array.Empty<Type>();
        }
    }

    private static bool IsSupported(MethodInfo method)
    {
        const MethodImplAttributes NotIL = MethodImplAttributes.CodeTypeMask | MethodImplAttributes.InternalCall | RuntimeAsync;
        return !method.IsAbstract && (method.Attributes & MethodAttributes.PinvokeImpl) == 0
            && (method.MethodImplementationFlags & NotIL) == 0
            && (method.CallingConvention & CallingConventions.VarArgs) == 0
            && !method.IsDefined(typeof(IteratorStateMachineAttribute)) && !method.IsDefined(typeof(AsyncIteratorStateMachineAttribute));
    }

    /// <summary>Returns the name in the source code, or null for code that the compiler generated.</summary>
    private static string? NameOf(Type type, MethodInfo method)
    {
        // The compiler moves the local function Total of Main to a method <Main>g__Total|0_0.
        Match local = Regex.Match(method.Name, @"^<.+>g__(\w+)\|");
        while (type.Name.StartsWith('<') && type.DeclaringType != null && local.Success)
        {
            type = type.DeclaringType;
        }

        if (type.FullName!.Contains('<') || (!local.Success && (method.Name.Contains('<') || method.IsDefined(typeof(CompilerGeneratedAttribute)))))
        {
            return null;
        }

        // Generic types have a suffix, such as Repository`1.
        return Regex.Replace(type.FullName, @"`\d+", string.Empty) + "." + (local.Success ? local.Groups[1].Value : method.Name);
    }

    /// <summary>
    /// Lists the argument count, then name, type, kind and bits of each argument, and of the result
    /// unless there is none. A task counts as its value.
    /// </summary>
    public static List<string> Describe(MethodInfo method)
    {
        ParameterInfo[] parameters = method.GetParameters();
        var description = new List<string> { parameters.Length.ToString() };
        foreach (ParameterInfo parameter in parameters)
        {
            Describe(description, parameter.Name ?? string.Empty, parameter.ParameterType);
        }

        Type result = method.ReturnType;
        if (Tasks.Of(result) is { } tasks)
        {
            result = tasks.ValueType ?? typeof(void);
        }

        if (result != typeof(void))
        {
            Describe(description, string.Empty, result);
        }

        return description;
    }

    private static void Describe(List<string> description, string name, Type declared)
    {
        Type type = Nullable.GetUnderlyingType(declared) ?? declared;
        var (kind, bits) = !Rewriter.CanBox(type) || type.ContainsGenericParameters ? ("opaque", 0)
            : type.IsEnum || type == typeof(Guid) ? ("string", 0)
            : Type.GetTypeCode(type) switch
            {
                TypeCode.Boolean => ("bool", 8),
                TypeCode.SByte => ("int", 8),
                TypeCode.Int16 => ("int", 16),
                TypeCode.Int32 => ("int", 32),
                TypeCode.Int64 => ("int", 64),
                TypeCode.Byte => ("uint", 8),
                TypeCode.UInt16 => ("uint", 16),
                TypeCode.UInt32 => ("uint", 32),
                TypeCode.UInt64 => ("uint", 64),
                TypeCode.Single => ("decimal", 32),
                TypeCode.Double => ("decimal", 64),
                TypeCode.Decimal => ("decimal", 0),
                TypeCode.Char => ("string", 16),
                TypeCode.String => ("string", 0),
                _ => ("nilable", 0),
            };
        description.AddRange(new[] { name, Values.NameOf(declared), kind, bits.ToString() });
    }
}
