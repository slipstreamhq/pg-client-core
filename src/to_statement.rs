use crate::Statement;
use crate::to_statement::private::{Sealed, ToStatementType};

mod private {
    use crate::conn::Inner;
    use crate::runtime::PgRuntime;
    use crate::{Error, Statement, prepare};
    use std::rc::Rc;

    pub trait Sealed {}

    pub enum ToStatementType<'a> {
        Statement(&'a Statement),
        Query(&'a str),
    }

    impl<'a> ToStatementType<'a> {
        pub(crate) fn as_query(&self) -> Option<&'a str> {
            match self {
                ToStatementType::Query(sql) => Some(sql),
                ToStatementType::Statement(_) => None,
            }
        }

        pub(crate) async fn into_statement<R: PgRuntime>(
            self,
            conn: &Rc<Inner<R>>,
        ) -> Result<Statement, Error> {
            match self {
                ToStatementType::Statement(s) => {
                    s.check_connection(conn)?;
                    Ok(s.clone())
                }
                ToStatementType::Query(s) => prepare::prepare(conn, s, &[]).await,
            }
        }
    }
}

/// A trait abstracting over prepared and unprepared statements.
///
/// Many methods are generic over this bound, so that they support both a raw query string as well as a statement which
/// was prepared previously.
///
/// This trait is "sealed" and cannot be implemented by anything outside this crate.
pub trait ToStatement: Sealed {
    #[doc(hidden)]
    fn __convert(&self) -> ToStatementType<'_>;
}

impl ToStatement for Statement {
    fn __convert(&self) -> ToStatementType<'_> {
        ToStatementType::Statement(self)
    }
}

impl Sealed for Statement {}

impl ToStatement for str {
    fn __convert(&self) -> ToStatementType<'_> {
        ToStatementType::Query(self)
    }
}

impl Sealed for str {}

impl ToStatement for String {
    fn __convert(&self) -> ToStatementType<'_> {
        ToStatementType::Query(self)
    }
}

impl Sealed for String {}
