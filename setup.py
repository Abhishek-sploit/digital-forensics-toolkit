from setuptools import setup, find_packages

setup(
    name='digital-forensics-toolkit',
    version='0.1',
    packages=find_packages(),
    install_requires=[
        'python-evtx',
        'Jinja2',
    ],
    entry_points={
        'console_scripts': [
            'df-toolkit = df_toolkit.main:main',
        ],
    },
)