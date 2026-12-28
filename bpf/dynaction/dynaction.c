// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/preempt_guard.h>

char __license[] SEC("license") = "Dual MIT/GPL";

enum {
    k_action_max_conditions = 4,
    k_action_max_writes = 16,
    k_action_string_words = 8,
};

enum action_operator {
    k_action_equals = 0,
    k_action_not_equals = 1,
    k_action_greater_than = 2,
    k_action_less_than = 3,
};

enum action_string_encoding {
    k_action_string_registers = 0,  // pointer in reg, length in len_reg
    k_action_string_terminated = 1, // pointer to a NUL terminated string in reg
    k_action_string_indirect = 2,   // reg points to struct action_string_header
};

// The start of a libstdc++ std::string.
struct action_string_header {
    u64 data;
    u64 len;
};

enum action_counter {
    k_action_counter_calls = 0,
    k_action_counter_matched = 1,
    k_action_counter_max = 2,
};

// Registers are identified by their position in ACTION_REGISTERS.
struct action_condition {
    u64 value;
    u64 string[k_action_string_words]; // zero padded
    u8 reg;
    u8 len_reg;
    u8 is_string;
    u8 string_len;
    u8 op;       // see enum action_operator
    u8 bitshift; // discards the undefined upper bits of narrow integers
    u8 is_signed;
    u8 string_encoding; // see enum action_string_encoding
};

struct action_write {
    u64 value;
    u8 dst_reg;
    u8 src_reg;
    u8 from_reg; // copy src_reg instead of writing value
    u8 _pad[5];
};

struct dynamic_action {
    struct action_condition conditions[k_action_max_conditions];
    struct action_write writes[k_action_max_writes];
    u64 expires_ns; // CLOCK_MONOTONIC
    u64 entry_ip;
    u64 return_ip; // a return instruction of the function, 0 to not skip
    u32 condition_count;
    u32 write_count;
    u8 dry_run;
    u8 _pad[7];
};

// Force the types into BTF so that bpf2go generates them.
const enum action_operator *unused_operator __attribute__((unused));
const enum action_string_encoding *unused_string_encoding __attribute__((unused));
const enum action_counter *unused_counter __attribute__((unused));

// Each action loads its own copy of this program. A constant definition lets the
// verifier drop every register write from dry runs, so those load on any kernel.
volatile const struct dynamic_action action = {};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, k_action_counter_max);
} action_counters SEC(".maps");

static __always_inline void action_count(u32 counter) {
    u64 *value = bpf_map_lookup_elem(&action_counters, &counter);
    if (value) {
        __sync_fetch_and_add(value, 1);
    }
}

// The first registers are in the order of the Go register ABI.
//
// The verifier accepts context accesses only at constant offsets, so register
// positions select an instruction instead of computing an address.
#if defined(__TARGET_ARCH_x86)
#define ACTION_REGISTERS(X)                                                                        \
    X(0, ax)                                                                                       \
    X(1, bx)                                                                                       \
    X(2, cx)                                                                                       \
    X(3, di)                                                                                       \
    X(4, si)                                                                                       \
    X(5, r8)                                                                                       \
    X(6, r9)                                                                                       \
    X(7, r10)                                                                                      \
    X(8, r11)                                                                                      \
    X(9, dx)
#define ACTION_IP ip
#elif defined(__TARGET_ARCH_arm64)
#define ACTION_REGISTERS(X)                                                                        \
    X(0, regs[0])                                                                                  \
    X(1, regs[1])                                                                                  \
    X(2, regs[2])                                                                                  \
    X(3, regs[3])                                                                                  \
    X(4, regs[4])                                                                                  \
    X(5, regs[5])                                                                                  \
    X(6, regs[6])                                                                                  \
    X(7, regs[7])                                                                                  \
    X(8, regs[8])                                                                                  \
    X(9, regs[9])                                                                                  \
    X(10, regs[10])                                                                                \
    X(11, regs[11])                                                                                \
    X(12, regs[12])                                                                                \
    X(13, regs[13])                                                                                \
    X(14, regs[14])                                                                                \
    X(15, regs[15])
#define ACTION_IP pc
#endif

#define ACTION_LOAD(ctx, field, out)                                                               \
    asm volatile("%[value] = *(u64 *)(%[base] + %[offset])"                                        \
                 : [value] "=r"(out)                                                               \
                 : [base] "r"(ctx), [offset] "i"(__builtin_offsetof(struct pt_regs, field)))

#define ACTION_STORE(ctx, field, in)                                                               \
    asm volatile(                                                                                  \
        "*(u64 *)(%[base] + %[offset]) = %[value]"                                                 \
        :                                                                                          \
        :                                                                                          \
        [base] "r"(ctx), [offset] "i"(__builtin_offsetof(struct pt_regs, field)), [value] "r"(in)  \
        : "memory")

#define ACTION_READ_CASE(index, field)                                                             \
    case index:                                                                                    \
        ACTION_LOAD(ctx, field, value);                                                            \
        break;

#define ACTION_WRITE_CASE(index, field)                                                            \
    case index:                                                                                    \
        ACTION_STORE(ctx, field, value);                                                           \
        break;

static __always_inline u64 action_read_reg(struct pt_regs *ctx, u8 reg) {
    u64 value = 0;
    switch (reg) {
        ACTION_REGISTERS(ACTION_READ_CASE)
    default:
        break;
    }
    return value;
}

static __always_inline void action_write_reg(struct pt_regs *ctx, u8 reg, u64 value) {
    switch (reg) {
        ACTION_REGISTERS(ACTION_WRITE_CASE)
    default:
        break;
    }
}

// Returns false when the string cannot be read.
static __always_inline bool action_locate_string(struct pt_regs *ctx,
                                                 const volatile struct action_condition *condition,
                                                 struct action_string_header *string) {
    string->data = action_read_reg(ctx, condition->reg);

    switch (condition->string_encoding) {
    case k_action_string_registers:
        string->len = action_read_reg(ctx, condition->len_reg);
        return true;
    case k_action_string_terminated: {
        char text[(k_action_string_words + 1) * sizeof(u64)];
        const long size = bpf_probe_read_user_str(text, sizeof(text), (const void *)string->data);
        if (size <= 0) {
            return false;
        }
        string->len = size - 1;
        return true;
    }
    case k_action_string_indirect:
        return bpf_probe_read_user(string, sizeof(*string), (const void *)string->data) == 0;
    default:
        return false;
    }
}

static __always_inline bool action_string_equals(struct pt_regs *ctx,
                                                 const volatile struct action_condition *condition,
                                                 bool *readable) {
    u64 string[k_action_string_words] = {};
    const u8 len = condition->string_len;

    struct action_string_header located = {};
    *readable = action_locate_string(ctx, condition, &located);
    if (!*readable || located.len != len) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    if (len > sizeof(string) || bpf_probe_read_user(string, len, (const void *)located.data)) {
        *readable = false;
        return false;
    }

    u64 difference = 0;
    for (u32 i = 0; i < k_action_string_words; i++) {
        difference |= string[i] ^ condition->string[i];
    }
    return difference == 0;
}

static __always_inline bool
action_integer_matches(struct pt_regs *ctx, const volatile struct action_condition *condition) {
    const u8 bitshift = condition->bitshift;
    const u64 raw = action_read_reg(ctx, condition->reg) << bitshift;
    const u64 expected = condition->value;

    if (condition->is_signed) {
        const s64 value = (s64)raw >> bitshift;
        switch (condition->op) {
        case k_action_equals:
            return value == (s64)expected;
        case k_action_not_equals:
            return value != (s64)expected;
        case k_action_greater_than:
            return value > (s64)expected;
        case k_action_less_than:
            return value < (s64)expected;
        default:
            return false;
        }
    }

    const u64 value = raw >> bitshift;
    switch (condition->op) {
    case k_action_equals:
        return value == expected;
    case k_action_not_equals:
        return value != expected;
    case k_action_greater_than:
        return value > expected;
    case k_action_less_than:
        return value < expected;
    default:
        return false;
    }
}

// An argument that cannot be read never matches, whatever the operator: when in
// doubt the function runs unchanged.
static __always_inline bool
action_condition_matches(struct pt_regs *ctx, const volatile struct action_condition *condition) {
    if (!condition->is_string) {
        return action_integer_matches(ctx, condition);
    }
    bool readable = false;
    const bool equal = action_string_equals(ctx, condition, &readable);
    return readable && equal == (condition->op == k_action_equals);
}

static __always_inline void action_write_registers(struct pt_regs *ctx) {
    u64 values[k_action_max_writes] = {};

    // A source register can also be a destination, so read all of them first.
    for (u32 i = 0; i < k_action_max_writes && i < action.write_count; i++) {
        values[i] = action.writes[i].from_reg ? action_read_reg(ctx, action.writes[i].src_reg)
                                              : action.writes[i].value;
    }
    for (u32 i = 0; i < k_action_max_writes && i < action.write_count; i++) {
        action_write_reg(ctx, action.writes[i].dst_reg, values[i]);
    }
}

SEC("uprobe/dynamic_action")
int GUARDED_PROG(obi_dynamic_action, struct pt_regs *, ctx) {
    // Another action on this address already redirected the call.
    u64 ip = 0;
    ACTION_LOAD(ctx, ACTION_IP, ip);
    if (ip != action.entry_ip) {
        return 0;
    }
    if (bpf_ktime_get_ns() >= action.expires_ns) {
        return 0;
    }
    action_count(k_action_counter_calls);

    for (u32 i = 0; i < k_action_max_conditions && i < action.condition_count; i++) {
        if (!action_condition_matches(ctx, &action.conditions[i])) {
            return 0;
        }
    }
    action_count(k_action_counter_matched);

    if (action.dry_run) {
        return 0;
    }

    action_write_registers(ctx);

    // At the entry the return address is still where a return instruction expects
    // it, so resuming on one returns to the caller without running the body. Probes
    // on that instruction, such as the end of a dynamic span, still fire.
    if (action.return_ip) {
        const u64 return_ip = action.return_ip;
        ACTION_STORE(ctx, ACTION_IP, return_ip);
    }
    return 0;
}
