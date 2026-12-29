# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# OBI evaluates this in an anonymous module of an instrumented process, with ENDPOINT and TOKEN set.
# It serves the protocol of pkg/internal/agentctl on an abstract Unix socket.

# An action stops when OBI has not renewed it for this long, for example after a crash.
ACTION_LEASE_SECONDS = 30
SOCKET_TIMEOUT_SECONDS = 5
MAX_SYMBOLS = 100_000
MAX_SYMBOL_BYTES = 65_536
MAX_CATALOG_BYTES = 64 * 1024 * 1024
MAX_REQUEST = 2 * 65_536
# Spans pause while OBI has not sent a request for this long.
SPAN_LEASE_SECONDS = 30
# OBI recognizes this ioctl on descriptor 0, and the first byte of its argument.
IOCTL_REQUEST = 0x0B10B1
IOCTL_OPERATION = "\x0b".b.freeze
MAX_ARGS = 12
MAX_VALUE_BYTES = 127
MAX_PAYLOAD = 1900
MAX_RENDER_DEPTH = 2
MAX_RENDER_ITEMS = 8
NO_ID = ("0" * 16).freeze

# Raised when a value does not fit the argument that was passed, so the call runs unchanged.
class Mismatch < StandardError; end
class Incomplete < StandardError; end

def self.now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

# Values have no declared type, so a constant is JSON, or a string when it is not valid JSON.
def self.constant(text)
  return nil if text == "zero"
  JSON.parse(text)
rescue JSON::ParserError
  text.dup
end

def self.decimal?(value)
  defined?(::BigDecimal) && ::BigDecimal === value
end

# Converts text to the type of an argument that was passed.
def self.convert(text, like)
  zero = text == "zero"
  case like
  when String then zero ? +"" : text.dup
  when Symbol then text.to_sym
  when Integer then zero ? 0 : Integer(text, 10)
  when Float then zero ? 0.0 : Float(text)
  when true, false
    raise Mismatch unless %w[true false zero].include?(text)
    text == "true"
  else
    return BigDecimal(zero ? "0" : text) if decimal?(like)
    constant(text)
  end
rescue ArgumentError
  raise Mismatch
end

# A method as `Shop::Cart#total` or `Shop.charge`.
Target = Struct.new(:owner, :name, :path) do
  def method
    owner.instance_method(name)
  end
end

class Reader
  def initialize(data)
    @data = data
    @offset = 0
  end

  def take(size)
    raise Incomplete if @offset + size > @data.bytesize
    taken = @data.byteslice(@offset, size)
    @offset += size
    taken
  end

  def bytes = take(take(4).unpack1("N"))
  def string = bytes.force_encoding(Encoding::UTF_8)
  def strings = Array.new(string.to_i) { string }
end

# The arguments that an action can name: leading positional ones, then keywords.
Parameters = Struct.new(:positional, :keywords) do
  def self.of(method)
    positional = []
    list = method.parameters
    list.each do |kind, name|
      # A required parameter after an optional one has no fixed position.
      break if !%i[req opt].include?(kind) || (kind == :req && positional.any? { |other, _| other == :opt })
      positional << [kind, name]
    end
    keywords = list.select { |kind, _| %i[keyreq key].include?(kind) }.map(&:last)
    new(positional.map { |_, name| name.to_s }, keywords)
  end

  def index(name)
    index = name.delete_prefix("arg").to_i
    raise ArgumentError, "the method has no #{name}" if index >= positional.size + keywords.size
    index
  end

  def names = positional + keywords.map(&:to_s)

  def key(index) = keywords[index - positional.size]

  def fetch(index, args, named)
    if index < positional.size
      raise Mismatch if index >= args.size
      return args[index]
    end
    named.fetch(key(index)) { raise Mismatch }
  end

  def store(index, value, args, named)
    index < positional.size ? args[index] = value : named[key(index)] = value
  end
end

# Describes values without running code of the application, which could be slow or have effects.
module Render
  CLASS = Kernel.instance_method(:class)
  VARIABLES = Kernel.instance_method(:instance_variables)
  VARIABLE = Kernel.instance_method(:instance_variable_get)
  NAME = Module.instance_method(:name)

  def self.attribute(value)
    bytes(text(value, 0))
  rescue StandardError
    "<#{class_name(value)}>"
  end

  def self.bytes(text)
    text.dup.force_encoding(Encoding::UTF_8).byteslice(0, MAX_VALUE_BYTES).scrub("")
  end

  def self.class_name(value) = NAME.bind_call(CLASS.bind_call(value)) || "Object"

  def self.text(value, depth)
    case value
    when nil then "nil"
    when true, false, Integer, Float then value.to_s
    when Symbol then depth.zero? ? value.name : value.inspect
    when String
      start = value.byteslice(0, MAX_VALUE_BYTES)
      return depth.zero? ? String.new(start) : String.new(start).inspect
    when Time then Time.instance_method(:to_s).bind_call(value)
    else
      return value.to_s("F") if defined?(::BigDecimal) && ::BigDecimal === value
      depth < MAX_RENDER_DEPTH ? nested(value, depth + 1) : "<#{class_name(value)}>"
    end
  end

  def self.nested(value, depth)
    type = CLASS.bind_call(value)
    if type == Array
      "[#{value.first(MAX_RENDER_ITEMS).map { |item| text(item, depth) }.join(", ")}]"
    elsif type == Hash
      "{#{value.first(MAX_RENDER_ITEMS).map { |key, item| "#{text(key, depth)} => #{text(item, depth)}" }.join(", ")}}"
    elsif Module === value || Proc === value
      "<#{type}>"
    else
      fields = VARIABLES.bind_call(value).first(MAX_RENDER_ITEMS).map do |name|
        "#{name.to_s.delete_prefix("@")}=#{text(VARIABLE.bind_call(value, name), depth)}"
      end
      fields.empty? ? "<#{class_name(value)}>" : "#{class_name(value)}(#{fields.join(", ")})"
    end
  end
end

# Tells OBI about calls through a system call that no driver handles.
module Reporter
  @invocations = Random.rand(1 << 56)
  @lock = Mutex.new

  class << self
    attr_accessor :last_request

    def ready
      @input ||= begin
        IO.for_fd(0, "r", autoclose: false)
      rescue Errno::EINVAL
        IO.for_fd(0, "w", autoclose: false)
      end
    rescue SystemCallError
      raise ArgumentError, "spans need the standard input of the process, which is closed"
    end

    def next_invocation = @lock.synchronize { @invocations += 1 }

    def signal(message)
      # Ruby overwrites the last byte of the buffer.
      @input.ioctl(IOCTL_REQUEST, IOCTL_OPERATION + message.b + "\0\0".b)
    rescue SystemCallError, IOError
      nil
    end

    # Tells OBI which call the requests of this thread belong to.
    def activate(call)
      call = nil unless call&.active
      return if Thread.current.thread_variable_get(:obi_call).equal?(call)
      Thread.current.thread_variable_set(:obi_call, call)
      signal("c#{call ? call.key : NO_ID + NO_ID}")
    end
  end
end

# One call of a method that has a span.
class Call
  attr_reader :key, :previous, :trace_id, :span_id, :flags, :active, :sdk

  def initialize(cookie, parameters, args, named)
    # Fibers have their own variables, and can take turns within a call.
    @previous = Thread.current[:obi_call]
    @previous = @previous.previous while @previous && !@previous.active
    @key = cookie.unpack1("H*") + format("%016x", Reporter.next_invocation)
    @span_id = SecureRandom.hex(8)
    @attributes = {}
    parameters.names.first(MAX_ARGS).each_index do |index|
      @attributes["arg#{index}"] = Render.attribute(parameters.fetch(index, args, named))
    rescue Mismatch
      next # The caller did not pass it.
    end

    parent = sdk_parent
    @sdk = !parent.nil?
    # The application left its trace on purpose, inside a call that belongs to that trace.
    new_root = @previous&.sdk && !@sdk
    parent_id = NO_ID
    @flags = 1
    if @sdk
      @trace_id = parent.hex_trace_id
      parent_id = parent.hex_span_id
      @flags = parent.trace_flags.sampled? ? 1 : 0
    elsif @previous && !new_root
      @trace_id = @previous.trace_id
      parent_id = @previous.span_id
      @flags = @previous.flags
    else
      @trace_id = SecureRandom.hex(16)
    end

    # Without a span of the application, OBI looks for the request that this call belongs to.
    adopt = !@sdk && !new_root
    Reporter.activate(@previous) if adopt
    @active = true
    @started = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
    Reporter.signal("s#{@key}#{@trace_id}#{@span_id}#{parent_id}#{format("%02x", @flags)}#{adopt ? 1 : 0}")
    Thread.current.thread_variable_set(:obi_call, self)
    # Other fibers run on this thread before the call ends.
    Reporter.activate(nil) if scheduled?
    Thread.current[:obi_call] = self
    attach_sdk(parent) if @sdk
  end

  def finish(result, error)
    duration = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - @started
    ::OpenTelemetry::Context.detach(@token) if @token
    if error
      @attributes["exception.message"] = Render.bytes(error.message.to_s)
    elsif result
      @attributes["return0"] = Render.attribute(result.first)
    end
    Reporter.signal("e#{@key}#{payload(duration, !error.nil?)}")
  rescue StandardError
    nil
  ensure
    @active = false
    Thread.current[:obi_call] = @previous
    if Thread.current.thread_variable_get(:obi_call).equal?(self)
      Reporter.activate(scheduled? ? nil : @previous)
    end
  end

  private

  def scheduled? = !Fiber.scheduler.nil?

  def sdk_parent
    return unless defined?(::OpenTelemetry::Trace) && defined?(::OpenTelemetry::Context)
    context = ::OpenTelemetry::Trace.current_span.context
    context if context.valid?
  rescue StandardError
    nil
  end

  def attach_sdk(parent)
    trace = ::OpenTelemetry::Trace
    own = trace::SpanContext.new(
      trace_id: parent.trace_id, span_id: [@span_id].pack("H*"), trace_flags: parent.trace_flags, tracestate: parent.tracestate
    )
    @token = ::OpenTelemetry::Context.attach(trace.context_with_span(trace.non_recording_span(own)))
  rescue StandardError
    nil
  end

  def payload(duration, failed)
    record = {
      v: 1, name: "dynamic", tid: @trace_id, sid: @span_id, durNs: duration.to_s, status: failed ? 2 : 0, attrs: @attributes
    }
    text = JSON.generate(record)
    (MAX_ARGS - 1).downto(0) do |index|
      break if text.bytesize <= MAX_PAYLOAD
      # Results and errors matter more than the last arguments.
      @attributes.delete("arg#{index}")
      text = JSON.generate(record)
    end
    text
  end
end

# Replaces one method while it has an action or a span.
class Hook
  attr_reader :target, :original, :parameters
  attr_accessor :action, :span

  def initialize(agent, target)
    @agent = agent
    @target = target
    @original = target.method
    @parameters = Parameters.of(@original)
    @pid = Process.pid
  end

  def install
    hook = self
    redefine do |owner, name|
      owner.define_method(name) { |*args, **named, &block| hook.run(self, args, named, block) }
    end
    @installed = @target.method
  end

  def remove
    return unless @installed && @target.method == @installed
    original = @original
    redefine { |owner, name| owner.define_method(name, original) }
  rescue NameError
    nil
  end

  def run(receiver, args, named, block)
    call = start(args, named)
    return perform(receiver, args, named, block) unless call
    begin
      result = [perform(receiver, args, named, block)]
      result.first
    rescue Exception => error
      raise
    ensure
      # A block can also leave the method without a result.
      call.finish(result, error)
    end
  end

  private

  def start(args, named)
    return unless @span && @pid == Process.pid && @agent.now - Reporter.last_request < SPAN_LEASE_SECONDS
    Call.new(@span, @parameters, args, named)
  rescue StandardError
    nil
  end

  def perform(receiver, args, named, block)
    action = @action
    outcome = action.decide(args, named) if action && @pid == Process.pid && action.active?
    case outcome
    when :error then raise RuntimeError, action.error
    when :skip then return action.result(args, named)
    when Array then args, named = outcome
    end
    @original.bind_call(receiver, *args, **named, &block)
  end

  def redefine
    owner = @target.owner
    name = @target.name
    visibility = %i[private protected].find { |kind| owner.send(:"#{kind}_method_defined?", name, false) } || :public
    # Ruby warns about redefining a method unless it has an alias.
    owner.send(:alias_method, name, name)
    yield owner, name
    owner.send(visibility, name)
  end
end

class Action
  attr_reader :hook, :error, :calls, :matched
  attr_writer :renewed

  def initialize(agent, hook, definition)
    @agent = agent
    @hook = hook
    @parameters = hook.parameters
    @renewed = agent.now
    @expires = @renewed + definition.string.to_i / 1000.0
    @dry_run = definition.string == "true"
    @mode = definition.string
    @conditions = definition.strings.each_slice(3).map { |arg, op, value| [@parameters.index(arg), op, value] }
    values = definition.strings
    case @mode
    when "set"
      @replacements = values.each_slice(2).map { |arg, value| [@parameters.index(arg), source(value)] }
    when "error"
      @error = values.first
    else
      raise ArgumentError, "skip.returns has #{values.size} values, a method has one result" if values.size > 1
      @result = values.empty? ? "zero" : source(values.first)
    end
    @calls = @matched = 0
  end

  def active?
    now = @agent.now
    now < @expires && now - @renewed < ACTION_LEASE_SECONDS
  end

  def result(args, named)
    @result.is_a?(Integer) ? @parameters.fetch(@result, args, named) : @agent.constant(@result)
  end

  # Returns :skip, :error, replaced arguments, or nil to run the method unchanged.
  def decide(args, named)
    @calls += 1
    return unless @conditions.all? { |condition| matches?(condition, args, named) }
    replaced = replace(args, named) if @mode == "set"
    result(args, named) if @mode == "skip"
    @matched += 1
    return if @dry_run
    @mode == "set" ? replaced : @mode.to_sym
  rescue StandardError
    nil
  end

  private

  # Names a parameter by its index, or a constant by its text.
  def source(text)
    text.match?(/\Aarg\d+\z/) ? @parameters.index(text) : text
  end

  def matches?((index, op, text), args, named)
    actual = @parameters.fetch(index, args, named)
    number = Integer === actual || Float === actual || @agent.decimal?(actual)
    return false unless number || String === actual || Symbol === actual || true == actual || false == actual
    expected = @agent.convert(text, actual)
    case op
    when "equals" then actual == expected
    when "not_equals" then actual != expected
    when "greater_than" then number && actual > expected
    when "less_than" then number && actual < expected
    end
  end

  def replace(args, named)
    replaced = args.dup
    replaced_named = named.dup
    @replacements.each do |index, source|
      like = @parameters.fetch(index, args, named)
      value = source.is_a?(Integer) ? @parameters.fetch(source, args, named) : @agent.convert(source, like)
      @parameters.store(index, value, replaced, replaced_named)
    end
    [replaced, replaced_named]
  end
end

class Catalog
  MODULE_NAME = Module.instance_method(:name)
  LISTS = %i[instance_methods private_instance_methods].map { |list| Module.instance_method(list) }
  SINGLETON_METHODS = Kernel.instance_method(:singleton_methods)
  SINGLETON_CLASS = Kernel.instance_method(:singleton_class)
  INSTANCE_METHOD = Module.instance_method(:instance_method)
  STDLIB = RbConfig::CONFIG.values_at("rubylibdir", "rubyarchdir").compact.map { |dir| "#{dir}/" }

  def self.methods
    found = {}
    size = 0
    add = lambda do |name, owner, method|
      return if found.size >= MAX_SYMBOLS || name.bytesize > MAX_SYMBOL_BYTES || size + name.bytesize > MAX_CATALOG_BYTES
      size += name.bytesize
      found[name] = Target.new(owner, method, name)
    end
    ObjectSpace.each_object(Module) do |mod|
      name = MODULE_NAME.bind_call(mod)
      next if name.nil? || name.start_with?("OpenTelemetry")
      LISTS.each do |list|
        list.bind_call(mod, false).each { |method| add.call("#{name}##{method}", mod, method) if application?(mod, method) }
      end
      methods = SINGLETON_METHODS.bind_call(mod, false)
      next if methods.empty?
      owner = SINGLETON_CLASS.bind_call(mod)
      methods.each { |method| add.call("#{name}.#{method}", owner, method) if application?(owner, method) }
    rescue StandardError
      next
    end
    found
  end

  # Excludes methods of the interpreter, of its standard library, and of this agent.
  def self.application?(owner, name)
    method = INSTANCE_METHOD.bind_call(owner, name)
    file, = method.source_location
    # A module can list methods that it aliases from an ancestor.
    method.owner == owner && !file.nil? && !file.start_with?("<internal:", "(obi)", *STDLIB)
  rescue NameError
    false
  end
end

class Server
  OPERATIONS = {
    list: 1, attach: 2, detach: 3, claim: 4, act: 5, detach_action: 6, renew: 7, describe: 8, heartbeat: 9
  }.freeze

  def initialize(agent)
    @agent = agent
    @token = [TOKEN].pack("H*")
    @actions = {}
    @hooks = {}
  end

  def stop
    @stopped = true
    reset
  end

  def serve
    @server = UNIXServer.new("\0#{ENDPOINT}")
    until @stopped
      begin
        handle(@server.accept) if @server.wait_readable(SOCKET_TIMEOUT_SECONDS)
      rescue StandardError
        nil
      end
      # Expired actions do nothing. Dropping them restores the methods as well.
      @actions.reject { |_, action| action.active? }.each_key { |cookie| detach_action(cookie) }
    end
    @server.close
  end

  private

  def reset
    @actions.keys.each { |cookie| detach_action(cookie) }
    @hooks.values.each do |hook|
      hook.span = nil
      release(hook)
    end
  end

  def handle(connection)
    data = +"".b
    while data.bytesize <= MAX_REQUEST && connection.wait_readable(SOCKET_TIMEOUT_SECONDS)
      data << connection.readpartial(65_536)
      begin
        request = parse(Reader.new(data))
      rescue Incomplete
        next
      end
      connection.write(answer(request))
      break
    end
  ensure
    connection.close
  end

  def parse(reader)
    request = { token: reader.take(16), session: reader.take(16), operation: OPERATIONS.key(reader.take(1).ord) }
    operation = request[:operation]
    request[:name] = reader.string if %i[attach act describe].include?(operation)
    request[:cookie] = reader.take(8) if %i[attach detach act detach_action renew].include?(operation)
    request[:definition] = Reader.new(reader.bytes) if operation == :act
    request
  end

  def answer(request)
    strings = command(request)
    return "\0".b unless strings
    "\0".b + [strings.size].pack("N") + strings.map { |text| wire(text) }.join
  rescue StandardError, NotImplementedError => error
    "\1".b + wire(error.message)
  end

  def wire(text)
    data = text.to_s.b
    [data.bytesize].pack("N") + data
  end

  def command(request)
    raise ArgumentError, "invalid agent token" unless valid?(request[:token])
    if request[:operation] == :claim
      reset if request[:session] != @session
      @session = request[:session]
      return
    end
    raise ArgumentError, "agent session was replaced" if request[:session] != @session
    Reporter.last_request = @agent.now
    cookie = request[:cookie]
    case request[:operation]
    when :list then (Catalog.methods.keys | @hooks.keys).sort
    when :attach then attach_span(cookie, request[:name])
    when :detach then detach_span(cookie)
    when :act then attach_action(cookie, request[:name], request[:definition])
    when :detach_action then detach_action(cookie)
    when :renew then renew(cookie)
    when :describe then describe(request[:name])
    # Loading a file can add methods that a pattern matches.
    when :heartbeat then [$LOADED_FEATURES.size]
    else raise ArgumentError, "unknown agent command"
    end
  end

  # Compares in constant time.
  def valid?(token)
    token.bytes.zip(@token.bytes).sum { |given, expected| given ^ expected }.zero?
  end

  # Returns the hook of a method. Call release when it did not get an action or a span.
  def hook(name)
    @hooks[name] ||= Hook.new(@agent, find(name)).tap(&:install)
  end

  def release(hook)
    return if hook.action || hook.span
    @hooks.delete(hook.target.path)
    hook.remove
  end

  def find(name)
    Catalog.methods[name] || raise(ArgumentError, "no loaded Ruby method is named #{name}")
  end

  def attach_span(cookie, name)
    Reporter.ready
    hook(name).span = cookie
    nil
  end

  def detach_span(cookie)
    @hooks.values.select { |hook| hook.span == cookie }.each do |hook|
      hook.span = nil
      release(hook)
    end
    nil
  end

  def attach_action(cookie, name, definition)
    hook = hook(name)
    raise ArgumentError, "the method already has an action" if hook.action
    hook.action = @actions[cookie] = Action.new(@agent, hook, definition)
    nil
  ensure
    release(hook) if hook
  end

  def detach_action(cookie)
    action = @actions.delete(cookie)
    return unless action
    action.hook.action = nil
    release(action.hook)
    nil
  end

  def renew(cookie)
    action = @actions[cookie] || raise(ArgumentError, "the action is no longer attached")
    action.renewed = @agent.now
    [action.calls, action.matched]
  end

  # The argument count, then name, type, kind and bits of each argument and of the result.
  def describe(name)
    names = (@hooks[name]&.parameters || Parameters.of(find(name).method)).names
    [names.size, *(names + [""]).flat_map { |name| [name, "any", "any", "0"] }]
  end
end

process = RubyVM.instance_variable_get(:@obi_dynamic_agent)
unless process && process[:id] == [Process.pid, ENDPOINT]
  process&.dig(:stop)&.call
  server = Server.new(self)
  RubyVM.instance_variable_set(:@obi_dynamic_agent, { id: [Process.pid, ENDPOINT], stop: server.method(:stop) })
  thread = Thread.new do
    require "io/wait"
    require "json"
    require "securerandom"
    require "socket"
    server.serve
  end
  thread.name = "obi-actions"
  thread.report_on_exception = false
end
