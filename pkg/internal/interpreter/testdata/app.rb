# frozen_string_literal: true

# Evaluates each line of standard input and prints the outcome.
require "bigdecimal"
require "io/wait"
require "json"

class Base
  def total(count)
    count * 2
  end
end

class Cart < Base
  def total(count)
    super + 1
  end

  def charge(amount, coupon = "NONE", retries: 3)
    "#{amount.inspect} #{coupon.inspect} #{retries.inspect}"
  end

  def each_item(count)
    Array.new(count) { |index| yield index }.sum
  end

  def self.create(name)
    "Cart #{name}"
  end

  def reveal(value) = secret(value)

  private

  def secret(value)
    "secret #{value}"
  end
end

# Records what the agent tells OBI.
module Recorder
  MESSAGES = []

  def ioctl(_request, message) = MESSAGES << message[1...-2]
end
IO.prepend(Recorder)

def recorded
  Recorder::MESSAGES.to_json.tap { Recorder::MESSAGES.clear }
end

class Unprintable
  def initialize(secret) = @secret = secret
  def inspect = abort("the agent must not run code of the application")
  alias to_s inspect
end

module Calls
  def self.nested(value, factor = 2) = value + charge_twice(factor)

  def self.charge_twice(value)
    raise ArgumentError, "negative" if value.negative?

    value * 2
  end

  def self.show(value) = value.nil?

  def self.leave = yield
end

def top_level(value)
  "top #{value}"
end

idle = ARGV.delete("idle")
$stdout.sync = true
puts "ready"
loop do
  next unless idle || $stdin.wait_readable(0.05)

  line = $stdin.gets || break
  begin
    puts eval(line)
  rescue StandardError => e
    puts "#{e.class}: #{e.message}"
  end
end
