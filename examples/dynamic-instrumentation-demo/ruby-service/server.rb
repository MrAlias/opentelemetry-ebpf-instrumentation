# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

require "json"
require "socket"
require "uri"
require_relative "loyalty"

class LoyaltyServer
  def initialize(port)
    @listener = TCPServer.new("0.0.0.0", port)
    @program = Loyalty::Program.new
  end

  def run
    loop { Thread.new(@listener.accept) { |socket| serve(socket) } }
  end

  def serve(socket)
    socket.timeout = 5
    target = socket.gets.to_s.split[1].to_s
    nil until ["\r\n", nil].include?(socket.gets)
    status, body = respond(*target.split("?", 2))
    socket.write("HTTP/1.1 #{status}\r\nContent-Type: application/json\r\n" \
                 "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
  ensure
    socket.close
  end

  def respond(path, query = "")
    return ["204 No Content", ""] if path == "/healthz"
    return ["404 Not Found", ""] if path != "/points"

    values = URI.decode_www_form(query).to_h
    points = @program.points(values.fetch("tier"), Integer(values.fetch("total_cents")))
    ["200 OK", JSON.generate(points: points)]
  rescue KeyError, ArgumentError
    ["400 Bad Request", ""]
  end
end

port = Integer(ENV.fetch("PORT", "18090"))
puts "Ruby loyalty service listening on #{port}"
$stdout.flush
LoyaltyServer.new(port).run
