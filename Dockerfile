ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim-trixie AS base
FROM base AS build
WORKDIR /src
COPY pyproject.toml .
RUN python -m venv /venv \
    && python -c "import tomllib; p = tomllib.load(open('pyproject.toml', 'rb')); \
print(*p['build-system']['requires'], *p['project']['dependencies'], *p['project']['optional-dependencies']['dev'], sep='\\n')" > /requirements.txt \
    && /venv/bin/pip install --no-cache-dir -r /requirements.txt
COPY README.md LICENSE NOTICE MANIFEST.in ./
COPY docs docs
COPY deity_informant_memory deity_informant_memory
COPY tests tests
RUN /venv/bin/python -m build --no-isolation --outdir /dist \
    && /venv/bin/pip install --no-deps --force-reinstall /dist/*.whl

FROM base AS bare
WORKDIR /src
COPY --from=build /dist /dist
COPY pyproject.toml tools/bare_imports.py ./
RUN pip install --no-cache-dir /dist/*.whl && pip check && python bare_imports.py > /bare.txt

FROM base AS test
ENV PATH="/venv/bin:${PATH}" OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2
COPY --from=build /venv /venv
COPY --from=build /dist /dist
COPY --from=bare /bare.txt /bare.txt
WORKDIR /src
COPY pyproject.toml .
COPY deity_informant_memory deity_informant_memory
COPY tests tests
COPY tools tools
WORKDIR /checks
COPY pyproject.toml .
COPY tests tests
CMD ["pytest", "tests/", "-n", "auto", "--dist=worksteal", "--cov=deity_informant_memory", "--cov-fail-under=86"]
