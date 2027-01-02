Name:           sentinel-dod-pki
Version:        2026.12.29
Release:        1%{?dist}
Summary:        DoD PKI Root and Intermediate CA trust bundle for Sentinel
License:        Apache-2.0
URL:            https://github.com/CodeFXR/Sentinel
Source0:        sentinel-dod-pki-%{version}.tar.gz
BuildArch:      noarch

%description
Versioned DoD PKI trust anchor and intermediate CA certificate bundle packaged
independently of Sentinel binaries so trust store updates follow DISA's CA
rotation cadence without requiring binary rebuilds.

%prep
%autosetup -n sentinel-dod-pki-%{version}

%build
# Pure data package: nothing to compile.

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}%{_datadir}/sentinel/pki/dod/roots
install -d -m 0755 %{buildroot}%{_datadir}/sentinel/pki/dod/intermediates
install -m 0644 pki/dod/manifest.json %{buildroot}%{_datadir}/sentinel/pki/dod/manifest.json
install -m 0644 pki/dod/roots/*.crt %{buildroot}%{_datadir}/sentinel/pki/dod/roots/
install -m 0644 pki/dod/intermediates/*.crt %{buildroot}%{_datadir}/sentinel/pki/dod/intermediates/

%files
%license LICENSE NOTICE
%{_datadir}/sentinel/pki/dod/

%changelog
* Tue Dec 29 2026 CodeFXR <support@codefxr.com> - 2026.12.29-1
- Initial noarch sentinel-dod-pki data package (Phase 0)
