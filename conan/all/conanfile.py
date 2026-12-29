import os
import shutil
import subprocess

from conan import ConanFile
from conan.errors import ConanInvalidConfiguration
from conan.tools.build import check_min_cppstd, stdcpp_library
from conan.tools.cmake import CMake, CMakeDeps, CMakeToolchain, cmake_layout
from conan.tools.files import copy, get, rmdir
from conan.tools.scm import Version

required_conan_version = ">=2.1"


class IyaSaml2SpConan(ConanFile):
    name = "iya-saml2-sp"
    description = "Server-side SAML 2.0 service provider for C and C++, with a CAEP and RISC Shared Signals receiver"
    license = "MIT"
    url = "https://github.com/conan-io/conan-center-index"
    homepage = "https://github.com/rcbj/saml2-sp-c"
    topics = ('saml', 'saml2', 'sso', 'caep', 'risc', 'shared-signals')
    package_type = "library"
    settings = "os", "arch", "compiler", "build_type"
    options = {
        "shared": [True, False],
        "fPIC": [True, False],
        # The embedded iya-sts PEP (iya-pep-c, pinned to a commit by
        # CMakeLists.txt). False builds the library without it, and a
        # configuration with a pep section is then refused at load.
        "pep": [True, False],
    }
    default_options = {
        "shared": False,
        "fPIC": True,
        "pep": True,
    }
    implements = ["auto_shared_fpic"]

    def config_options(self):
        # Defining config_options replaces auto_shared_fpic's, so do its part here.
        if self.settings.os == "Windows":
            self.options.rm_safe("fPIC")
        # The pep option, and libiya_pep, arrived in 0.2.0.
        if Version(self.version) < "0.2.0":
            del self.options.pep

    def layout(self):
        cmake_layout(self, src_folder="src")

    def requirements(self):
        # libjwt >= 3.8.0 and xmlsec1 >= 1.3.14 (its OpenSSL backend) are not
        # in ConanCenter at those versions, so they are not requirements here:
        # CMake finds them through pkg-config. Where the system does not
        # package them, scripts/build-crypto-deps.sh builds both, pinned and
        # checksummed, into a prefix; set PKG_CONFIG_PATH to its lib/pkgconfig.
        # Run it with OPENSSL_PREFIX set to this recipe's resolved openssl
        # package folder, so every library links the same OpenSSL.
        # validate() refuses the build when they cannot be found.
        self.requires("openssl/[>=3.5 <4]")
        self.requires("libxml2/[>=2.12 <3]")
        self.requires("zlib/[>=1.2.11 <2]")

    def validate(self):
        check_min_cppstd(self, 17)
        # POSIX sockets and threads; the library has not been ported to Windows.
        if self.settings.os == "Windows":
            raise ConanInvalidConfiguration(f"{self.ref} does not support Windows yet")
        # Releases before 0.5.0 carry their cryptography on OpenSSL alone.
        if Version(self.version) >= "0.5.0" and (shutil.which("pkg-config") is None or subprocess.run(
                ["pkg-config", "--atleast-version=3.8.0", "libjwt"]).returncode != 0 or subprocess.run(
                ["pkg-config", "--atleast-version=1.3.14", "xmlsec1-openssl"]).returncode != 0):
            raise ConanInvalidConfiguration(
                f"{self.ref} needs libjwt >= 3.8.0 and xmlsec1 >= 1.3.14 through pkg-config; "
                "scripts/build-crypto-deps.sh in the source tree builds both")

    def build_requirements(self):
        self.tool_requires("cmake/[>=3.16 <4]")

    def source(self):
        get(self, **self.conan_data["sources"][self.version], strip_root=True)

    def generate(self):
        tc = CMakeToolchain(self)
        tc.cache_variables["IYA_SAML_BUILD_TESTS"] = False
        tc.cache_variables["IYA_SAML_BUILD_PROGRAMS"] = False
        if self.options.get_safe("pep") is not None:
            tc.cache_variables["IYA_SAML_PEP"] = bool(self.options.pep)
        tc.generate()
        CMakeDeps(self).generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        copy(self, "LICENSE", self.source_folder, os.path.join(self.package_folder, "licenses"))
        cmake = CMake(self)
        cmake.install()
        rmdir(self, os.path.join(self.package_folder, "lib", "cmake"))

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "iya_saml")
        self.cpp_info.set_property("cmake_target_name", "iya::saml")
        # libiya_pep is installed beside libiya_saml, which links it.
        self.cpp_info.libs = ["iya_saml", "iya_pep"] if self.options.get_safe("pep") else ["iya_saml"]
        if self.settings.os in ["Linux", "FreeBSD"]:
            self.cpp_info.system_libs.append("pthread")
        if not self.options.shared:
            libcxx = stdcpp_library(self)
            if libcxx:
                self.cpp_info.system_libs.append(libcxx)
