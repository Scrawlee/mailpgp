//! The compiled part of the Python package. The requests are made in Python.

use mailpgp::{Config, Error, Step};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use std::sync::{Arc, Mutex, MutexGuard};

pyo3::import_exception!(mailpgp, MailpgpError);

fn raise(e: Error) -> PyErr {
    MailpgpError::new_err((e.code(), e.to_string()))
}

#[pyclass(frozen)]
struct Request(mailpgp::Request);

#[pymethods]
impl Request {
    #[getter]
    fn url(&self) -> &str {
        &self.0.url
    }

    #[getter]
    fn accept(&self) -> &str {
        self.0.accept
    }
}

#[pyclass(frozen)]
struct Key(Arc<mailpgp::Key>);

#[pymethods]
impl Key {
    fn seal<'py>(&self, py: Python<'py>, message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let sealed = py.detach(|| mailpgp::seal_message(message, &self.0));
        Ok(PyBytes::new(py, &sealed.map_err(raise)?))
    }
}

#[pyclass(frozen)]
struct Directory(Mutex<mailpgp::Directory>);

impl Directory {
    fn lock(&self) -> MutexGuard<'_, mailpgp::Directory> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[pymethods]
impl Directory {
    #[new]
    fn new(dns_server: Option<String>, key_server: Option<String>) -> Self {
        let mut config = Config::default();
        if let Some(url) = dns_server {
            config.dns_server = url;
        }
        if let Some(url) = key_server {
            config.key_server = url;
        }
        Self(Mutex::new(mailpgp::Directory::new(config)))
    }

    /// A `Request` to make, a `Key`, or the status that says why there is none.
    fn next(&self, py: Python<'_>, address: &str) -> PyResult<Py<PyAny>> {
        let step = self.lock().next(address).map_err(raise)?;
        Ok(match step {
            Step::Fetch(request) => Py::new(py, Request(request))?.into_any(),
            Step::Found(key) => Py::new(py, Key(key))?.into_any(),
            Step::Missing(status) => status.as_str().into_pyobject(py)?.into_any().unbind(),
        })
    }

    /// The result of a request. No status: there was no response.
    #[pyo3(signature = (request, status=None, body=None))]
    fn answer(&self, py: Python<'_>, request: &Request, status: Option<u16>, body: Option<&[u8]>) {
        py.detach(|| {
            let response = status.map(|status| (status, body.unwrap_or_default()));
            self.lock().answer(&request.0, response);
        });
    }
}

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Directory>()?;
    module.add_class::<Key>()?;
    module.add_class::<Request>()
}
