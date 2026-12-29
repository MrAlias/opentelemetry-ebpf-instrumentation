FROM gcc:14-trixie@sha256:5a07fd96b737548c7e4a006560bbec0b7b9ee49903d23b25d0241def7d372567 AS builder

WORKDIR /src
COPY *.c *.cpp *.h *.hpp ./
# OBI reads the arguments of functions from the debug information.
RUN gcc -O2 -g -Wall -Wextra -Werror -c http_server.c tax.c tax_server.c \
    && gcc -o /tax tax_server.o tax.o http_server.o \
    && g++ -O2 -g -Wall -Wextra -Werror -o /shipping shipping_server.cpp shipping.cpp http_server.o

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS runtime
RUN useradd --no-create-home --uid 10001 demo
USER demo

FROM runtime AS tax-c
COPY --from=builder /tax /tax
EXPOSE 18086
ENTRYPOINT ["/tax"]

FROM runtime AS shipping-cpp
COPY --from=builder /shipping /shipping
EXPOSE 18087
ENTRYPOINT ["/shipping"]
