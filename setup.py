from setuptools import setup, find_packages

setup(
    name='digital-forensics-toolkit',
    version='0.1',
    packages=find_packages(),
    install_requires=[
        'python-evtx',
        'python-registry',
        'Jinja2',
    ],
    package_data={
        'df_toolkit': ['templates/*.html'],
    },
    entry_points={
        'console_scripts': [
            'df-toolkit = df_toolkit.main:main',
            'df-toolkit-web = df_toolkit.web_app:main',
        ],
    },
)