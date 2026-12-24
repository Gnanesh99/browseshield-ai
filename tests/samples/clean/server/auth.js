exports.requireLogin = (req, res, next) => (req.user ? next() : res.sendStatus(401));
exports.requireAdmin = (req, res, next) => (req.user.admin ? next() : res.sendStatus(403));
