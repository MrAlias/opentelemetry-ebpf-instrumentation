FROM ruby:4.0-slim-trixie@sha256:a8dbaa17068941812c9eeee3cfccf8ee4e46ca862eb70edf12659bc261b49f57

RUN useradd --no-create-home --uid 10001 demo
WORKDIR /app
COPY *.rb ./
USER demo
EXPOSE 18090
ENTRYPOINT ["ruby", "server.rb"]
