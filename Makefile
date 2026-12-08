.PHONY: requirements check unit_test_acme_dns_tiny_success_san unit_test_acme_account_rollover unit_test_acme_account_deactivate

DEFAULT: requirements

virtual_env = $$VIRTUAL_ENV
container_registry = registry.adorsaz.ch/adrien/acme-dns-tiny

requirements:
ifndef virtual_env
	pip3 install --user --upgrade -r tests/requirements.txt
endif
ifdef virtual_env
	pip3 install --upgrade -r tests/requirements.txt
endif

compile:
	python3 -m py_compile acme_dns_tiny.py tools/*.py tests/*.py

pep8:
	pycodestyle --max-line-length=99 --ignore=E401,W503 --exclude=tests .
	pycodestyle --max-line-length=99 --ignore=E722 tests

lint:
	pylint acme_dns_tiny.py
	pylint tools/acme_account_deactivate.py
	pylint tools/acme_account_rollover.py
	pylint tests/config_factory.py
	pylint tests/staging_test_acme_dns_tiny.py
	pylint --disable=W0702 tests/unit_test_acme_dns_tiny.py
	pylint tests/staging_test_acme_account_deactivate.py
	pylint tests/staging_test_acme_account_rollover.py
	yamllint -f colored .

check: requirements compile pep8 lint

unit_test_acme_dns_tiny_success_san: requirements
	python3 -m unittest tests.test_acme_dns_tiny.TestACMEDNSTiny.test_success_san

unit_test_acme_account_rollover: requirements
	python3 -m unittest tests.staging_test_acme_account_rollover.TestACMEAccountRollover.test_success_account_rollover

unit_test_acme_account_deactivate: requirements
	python3 -m unittest tests.staging_test_acme_account_deactivate.TestACMEAccountDeactivate.test_success_account_deactivate

unit_test_all_with_coverage: requirements
	python3-coverage run --source ./ -m unittest -v tests.unit_test_acme_dns_tiny tests.staging_test_acme_dns_tiny tests.staging_test_acme_account_rollover tests.staging_test_acme_account_deactivate
	python3-coverage report --include=acme_dns_tiny.py,tools/acme_account_rollover.py,tools/acme_account_deactivate.py
	python3-coverage html

container_publish: container_build
	podman login "$(container_registry)"
	podman push "$(container_registry):debian-oldstable-slim"
	podman push "$(container_registry):debian-stable-slim"
	podman push "$(container_registry):debian-testing-slim"

container_build:
	podman build --build-arg DEBIAN_RELEASE="oldstable" \
		-t "$(container_registry):debian-oldstable-slim" \
		-f containers/Containerfile
	podman build --build-arg DEBIAN_RELEASE="stable" \
		-t "$(container_registry):debian-stable-slim" \
		-f containers/Containerfile
	podman build --build-arg DEBIAN_RELEASE="testing" \
		-t "$(container_registry):debian-testing-slim" \
		-f containers/Containerfile
