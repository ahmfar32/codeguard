from setuptools import setup, find_packages

setup(
    name="codeguard",
    version="1.0.0",
    description="Code Review & Security Hardening Tool",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[],
    extras_require={
        "web": ["flask>=2.0"],
    },
    entry_points={
        "console_scripts": [
            "codeguard=codeguard.cli:main",
        ],
    },
    package_data={
        "codeguard.web": ["index.html"],
    },
)
