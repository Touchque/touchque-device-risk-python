from setuptools import setup, find_packages

setup(
    name="touchque-device-risk",
    version="1.1.0",
    description="Official Python server SDK for Touchque Device Risk: check a browser's identification, read and search identifications, report site activity",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Touchque",
    author_email="developer@touchque.com",
    url="https://touchque.com",
    project_urls={
        "Source": "https://github.com/Touchque/touchque-device-risk-python",
    },
    packages=find_packages(exclude=["tests", "tests.*"]),
    install_requires=[
        "requests>=2.25.1",
    ],
    extras_require={
        "dev": ["pytest>=7.0.0"],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.7",
)
