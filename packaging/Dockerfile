# The server only. An agent belongs on the machine that it watches.
#   docker build -f packaging/Dockerfile -t nabasiem .
#   docker run --rm -v naba:/var/lib/nabasiem nabasiem init        # Prints the first tokens, once
#   docker run -d --name nabasiem -p 7443:7443 -v naba:/var/lib/nabasiem \
#     -v ./nabasiem.yml:/etc/nabasiem/nabasiem.yml:ro -v ./tls:/tls:ro --read-only --cap-drop ALL nabasiem
# In your nabasiem.yml, set listen to 0.0.0.0:7443, tls to the files in /tls, and data_dir, rules_dir and
# parsers_dir to the folders below. The key belongs to the account of the server and nobody else:
#   chown 65532 tls/key.pem && chmod 600 tls/key.pem
# For several servers (docs/CLUSTER.md), also publish the port of cluster.listen, but only to the other nodes, such as -p 10.0.0.5:7444:7444
FROM rust:1.90-alpine AS build
RUN apk add --no-cache musl-dev gcc g++ make cmake perl
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p nabasiem && mkdir /data \
 && sed -i -e 's|^data_dir: data |data_dir: /var/lib/nabasiem |' -e 's|^rules_dir: |&/etc/nabasiem/|' -e 's|^parsers_dir: |&/etc/nabasiem/|' nabasiem.example.yml \
 && [ "$(grep -c '^[a-z]*_dir: /' nabasiem.example.yml)" = 3 ]

FROM scratch
COPY --from=build /src/target/release/nabasiem /nabasiem
COPY --from=build /src/nabasiem.example.yml /etc/nabasiem/nabasiem.yml
COPY --from=build /src/rules /etc/nabasiem/rules
COPY --from=build /src/parsers /etc/nabasiem/parsers
COPY --from=build --chown=65532:65532 /data /var/lib/nabasiem
USER 65532:65532
VOLUME /var/lib/nabasiem
EXPOSE 7443
ENTRYPOINT ["/nabasiem", "--config", "/etc/nabasiem/nabasiem.yml"]
CMD ["serve"]
