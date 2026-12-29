# Evaluates each line of standard input and prints the outcome.
import asyncio
import decimal
import fcntl
import functools
import json
import select
import sys


messages = []


def record(descriptor, request, message, mutate):
    messages.append(message[1:-1].decode())


def recorded():
    """Returns what the agent told OBI since the last time."""
    taken = json.dumps(messages)
    messages.clear()
    return taken


fcntl.ioctl = record


def announce(function):
    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        return "decorated " + str(function(*args, **kwargs))

    return wrapper


def charge(amount, coupon="NONE", *, retries=3):
    return "%r %r %r" % (amount, coupon, retries)


@announce
def decorated(value):
    return value


def closure(offset):
    def add(value):
        return value + offset

    return add


add_five = closure(5)


async def fetch(url):
    await asyncio.sleep(0)
    return "fetched " + url


async def step(name):
    await asyncio.sleep(0)
    return name


async def race():
    return await asyncio.gather(step("a"), step("b"))


class Unprintable:
    def __init__(self, secret):
        self.secret = secret

    def __repr__(self):
        raise SystemExit("the agent must not run code of the application")

    __str__ = __repr__


def ignore(value):
    pass


def nested(value, factor=2):
    return closure(value)(charge_twice(factor))


def charge_twice(value):
    if value < 0:
        raise ValueError("negative")
    return value * 2


def countdown(start):
    while start:
        yield start
        start -= 1


class Base:
    def total(self, count):
        return count * 2


class Cart(Base):
    def total(self, count):
        return super().total(count) + 1

    @staticmethod
    def tax(price):
        return price / 10

    @classmethod
    def create(cls, name):
        return cls.__name__ + name

    @property
    def owner(self):
        return "owner"


Decimal = decimal.Decimal
run = asyncio.run
idle = "idle" in sys.argv
print("ready", flush=True)
while True:
    if not idle and not select.select([sys.stdin], [], [], 0.05)[0]:
        continue
    line = sys.stdin.readline()
    if not line:
        break
    try:
        print(eval(line), flush=True)
    except Exception as error:
        print("%s: %s" % (type(error).__name__, error), flush=True)
