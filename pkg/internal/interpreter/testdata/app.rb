# frozen_string_literal: true

# Evaluates each line of standard input and prints the outcome.
require "bigdecimal"
require "io/wait"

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

def top_level(value)
  "top #{value}"
end

$stdout.sync = true
puts "ready"
loop do
  next unless $stdin.wait_readable(0.05)

  line = $stdin.gets || break
  begin
    puts eval(line)
  rescue StandardError => e
    puts "#{e.class}: #{e.message}"
  end
end
