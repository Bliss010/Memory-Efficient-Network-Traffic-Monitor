# Sketch-Radar: builds the C++ server, runs the unit and server tests (a failing test stops the build),
# and packs the server with the web pages, the trained trees and the real CTU-13 sample.
# CAIDA data is never included (CAIDA Acceptable Use Agreement).
FROM gcc:13-bookworm AS build
WORKDIR /src
COPY core core
COPY cli cli
COPY server server
COPY tests tests
COPY Makefile .
RUN make LDFLAGS="-static-libstdc++ -static-libgcc" monitor-server run_tests run_server_tests \
 && ./run_tests > /dev/null && ./run_server_tests > /dev/null && echo "all tests passed"

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=build /src/monitor-server /app/monitor-server
COPY web web
COPY models models
COPY data/sample data/sample
COPY data/README.md data/README.md
RUN mkdir -p results
ENV PORT=8080
EXPOSE 8080
# PORT is set by the host (for example Render); --host 0.0.0.0 accepts outside connections
CMD ["/app/monitor-server", "--host", "0.0.0.0", "--root", "/app", "--no-open"]
