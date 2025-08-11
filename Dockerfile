FROM golang:1.24
WORKDIR /app
COPY . .
RUN apt-get update && apt-get install -y clang llvm libelf-dev libbpf-dev
RUN make all
CMD ["./bin/probex"]
