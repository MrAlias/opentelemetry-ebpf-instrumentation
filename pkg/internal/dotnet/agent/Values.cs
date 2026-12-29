// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;

namespace OpenTelemetry.Obi;

/// <summary>Converts values from and to text.</summary>
internal static class Values
{
    public const string Zero = "zero";
    private const int MaxBytes = 127, MaxDepth = 2, MaxItems = 8;
    private static readonly ConcurrentDictionary<Type, (string Name, FieldInfo Field)[]> Fields = new();

    /// <summary>Reports whether text can describe a value of the type completely.</summary>
    public static bool IsScalar(Type type) => type.IsEnum || type == typeof(Guid)
        || (Type.GetTypeCode(type) is not (TypeCode.Object or TypeCode.DateTime or TypeCode.DBNull or TypeCode.Empty));

    /// <summary>Converts text to a value of the type, and throws when that is not possible.</summary>
    public static object? Parse(string text, Type type)
    {
        if (type.ContainsGenericParameters || !Rewriter.CanBox(type))
        {
            throw new NotSupportedException($"values of the type {NameOf(type)} are not supported");
        }

        Type scalar = Nullable.GetUnderlyingType(type) ?? type;
        if (text == Zero)
        {
            return type == typeof(string) ? string.Empty
                : !type.IsValueType || scalar != type ? null : RuntimeHelpers.GetUninitializedObject(type);
        }

        if (!IsScalar(scalar))
        {
            throw new NotSupportedException($"values of the type {NameOf(type)} can only be \"{Zero}\" or an argument");
        }

        try
        {
            return scalar.IsEnum ? Enum.Parse(scalar, text)
                : scalar == typeof(Guid) ? Guid.Parse(text)
                : Convert.ChangeType(text, scalar, CultureInfo.InvariantCulture);
        }
        catch (Exception error) when (error is FormatException or OverflowException or ArgumentException)
        {
            throw new ArgumentException($"\"{text}\" is not a {NameOf(type)}");
        }
    }

    public static string NameOf(Type type)
    {
        if (!type.IsGenericType)
        {
            return type.FullName ?? type.Name;
        }

        string name = (type.GetGenericTypeDefinition().FullName ?? type.Name).Split('`')[0];
        return $"{name}<{string.Join(", ", type.GetGenericArguments().Select(NameOf))}>";
    }

    /// <summary>Describes a value without running code of the application, which could be slow or have effects.</summary>
    public static string Describe(object? value)
    {
        try
        {
            return Truncate(Render(value, 0));
        }
        catch (Exception)
        {
            return $"<{value!.GetType().Name}>";
        }
    }

    public static string DescribeError(object error)
    {
        try
        {
            string? message = (error as Exception)?.Message;
            return Truncate(string.IsNullOrEmpty(message) ? error.GetType().Name : message);
        }
        catch (Exception)
        {
            return error.GetType().Name;
        }
    }

    private static string Render(object? value, int depth)
    {
        if (value == null)
        {
            return "null";
        }

        if (value is string text)
        {
            text = text.Length > MaxBytes ? text[..MaxBytes] : text;
            return depth == 0 ? text : $"'{text}'";
        }

        Type type = value.GetType();
        if (IsScalar(type) || value is DateTime or DateTimeOffset or TimeSpan or DateOnly or TimeOnly)
        {
            return value is DateTime or DateTimeOffset ? ((IFormattable)value).ToString("O", CultureInfo.InvariantCulture)
                : Convert.ToString(value, CultureInfo.InvariantCulture)!;
        }

        if (depth == MaxDepth || value is Type or Delegate or MemberInfo)
        {
            return $"<{type.Name}>";
        }

        // Other collections can run code of the application, such as a database query.
        if (value is Array || type.Namespace is "System.Collections.Generic" or "System.Collections.Immutable")
        {
            return RenderItems(value, depth);
        }

        if (!Catalog.IsApplication(type.Assembly) && !IsTuple(type))
        {
            return $"<{type.Name}>";
        }

        var fields = Fields.GetOrAdd(type, ReadFields);
        return fields.Length == 0 ? $"<{type.Name}>"
            : $"{type.Name.Split('`')[0]}({string.Join(", ", fields.Select(field => $"{field.Name}={Render(field.Field.GetValue(value), depth + 1)}"))})";
    }

    private static bool IsTuple(Type type) => type.IsAssignableTo(typeof(ITuple));

    private static string RenderItems(object value, int depth)
    {
        if (value is IDictionary dictionary)
        {
            var entries = new List<string>();
            foreach (DictionaryEntry entry in dictionary)
            {
                if (entries.Count == MaxItems)
                {
                    break;
                }

                entries.Add($"{Render(entry.Key, depth + 1)}: {Render(entry.Value, depth + 1)}");
            }

            return $"{{{string.Join(", ", entries)}}}";
        }

        return value is ICollection items
            ? $"[{string.Join(", ", items.Cast<object?>().Take(MaxItems).Select(item => Render(item, depth + 1)))}]"
            : $"<{value.GetType().Name}>";
    }

    private static (string Name, FieldInfo Field)[] ReadFields(Type type)
    {
        const BindingFlags All = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        return type.GetFields(All).Where(field => Rewriter.CanBox(field.FieldType)).Take(MaxItems).Select(field =>
        {
            // The compiler calls the field of a property <Name>k__BackingField.
            int end = field.Name.IndexOf('>');
            return (end > 1 ? field.Name[1..end] : field.Name, field);
        }).ToArray();
    }

    private static string Truncate(string text)
    {
        if (text.Length * 3 <= MaxBytes || Encoding.UTF8.GetByteCount(text) <= MaxBytes)
        {
            return text;
        }

        int size = 0, length = 0;
        foreach (Rune rune in text.EnumerateRunes())
        {
            size += rune.Utf8SequenceLength;
            if (size > MaxBytes)
            {
                break;
            }

            length += rune.Utf16SequenceLength;
        }

        return text[..length];
    }

    public static string Quote(string text)
    {
        var quoted = new StringBuilder("\"");
        foreach (char character in text)
        {
            if (character is '"' or '\\')
            {
                quoted.Append('\\').Append(character);
            }
            else if (character < ' ')
            {
                quoted.Append("\\u").Append(((int)character).ToString("x4"));
            }
            else
            {
                quoted.Append(character);
            }
        }

        return quoted.Append('"').ToString();
    }
}
