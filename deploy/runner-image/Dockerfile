# linux/arm64 manifest of myoung34/github-runner ubuntu-noble (runner 2.338.2), verified in #3 and #6.
# CI overrides BASE only for an amd64 probe copy of the same release; the
# deployed image is always built from this default.
ARG BASE=docker.io/myoung34/github-runner@sha256:88b207ee728a50a43bbdd66af5d8c5e93ff88a01713a3928b4d58718ae0ad92f
FROM ${BASE}

USER root
COPY --chown=0:0 entrypoint /gharp/entrypoint
# The agent runs the root read-only, so the files config.sh writes there are
# links into the lease's volume. A new empty volume copies /runner-state's owner.
RUN chown 0:0 /gharp /gharp/entrypoint \
	&& chmod 0755 /gharp /gharp/entrypoint \
	&& install -d -o 1001 -g 1001 -m 0700 /runner-state \
	&& for f in .runner .credentials .credentials_rsaparams .env .path; do \
		rm -f "/actions-runner/$f" && ln -s "/runner-state/$f" "/actions-runner/$f" || exit 1; \
	done

USER 1001:1001
ENTRYPOINT ["/gharp/entrypoint"]
