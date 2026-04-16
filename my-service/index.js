const express = require("express")
const db = require("./db")
const app = express()
const bcr = require('bcryptjs')
const jwt = require('jsonwebtoken')
app.use(express.json())

const PORT = 3000
const SECRET = "123123123"

const auth = (req, res, next) => {
    const authHeader = req.headers.authorization

    if (!authHeader) return res.status(401).json({ error: "Failed to provide token" })

    const token = authHeader.split(" ")[1]
    if (!token) return res.status(401).json({ error: "Token has invalid form" })

    try {
        const decoded = jwt.verify(token, SECRET)
        req.user = decoded
        next()
    } catch (error) {
        console.error(error)
        return res.status(403).json({ error: "Invalid token" })
    }
}

app.post("/api/auth/register", (req, res) => {
    try {
        console.log(req.body);
        const { username, password, email, role } = req.body

        if (!username || !password) {
            return res.status(400).json({ error: "." })
        }

        if (username.length < 3) {
            return res.status(400).json({ error: "Недостаточно символов в пароле" })
        }
        if (password.length < 6) {
            return res.status(400).json({ error: "Недостаточно символов в пароле" })
        }

        const existing = db.prepare(
            "SELECT id FROM users WHERE username = ?"
        ).get(username)

        if (existing) return res.status(409).json({ error: "Пользователь уже существует" })

        const salt = bcr.genSaltSync(10)
        const hash = bcr.hashSync(password, salt)

        const info = db.prepare(`INSERT INTO users (username, email, password, role)
            VALUES(?,?,?,?)`).run(username.trim(), email.trim(), hash, role || "user")

        const newUser = db.prepare(`SELECT * FROM users WHERE id = ?`).get(info.lastInsertRowid)

        const { password: _, ...safeUser } = newUser

        const token = jwt.sign({ ...safeUser }, SECRET, { expiresIn: "24h" })
        res.status(201).json({ success: true, token, user: safeUser })
    } catch (err) {
        console.error(err)
        return res.status(500).json({ error: "Failed to create" })
    }
})

app.post("/api/auth/login", (req, res) => {
    try {
        const { username, password } = req.body
        if (!username || !password) {
            return res.status(400).json({ error: "Missing data" })
        }

        const user = db.prepare(
            "SELECT * FROM users WHERE username = ?"
        ).get(username)
        if (!user) {
            return res.status(400).json({ error: "Пользователя нету" })
        }

        const valid = bcr.compareSync(password, user.password)
        if (!valid) return res.status(400).json({ error: "Пароль невереный" })

        const { password: _, ...safeUser } = user
        const token = jwt.sign({ ...safeUser }, SECRET, { expiresIn: "24h" })
        res.status(200).json({ success: true, token, user: safeUser })
    } catch (error) {
        console.error(error)
        return res.status(500).json({ error: "Something wrong" })
    }
})

app.post("/api/articles", auth, (req, res) => {
    try {
        const { title, description, text } = req.body

        if (!title || !title.trim()) {
            return res
                .status(400)
                .json({ error: "Нужно указать заголовок статьи" })
        }

        if (!description || !description.trim()) {
            return res
                .status(400)
                .json({ error: "Нужно указать описание статьи" })
        }

        if (!text || !text.trim()) {
            return res
                .status(400)
                .json({ error: "Нужно указать текст статьи" })
        }

        const info = db.prepare(`
            INSERT INTO articles (title, description, text, createdBy)
            VALUES (?, ?, ?, ?)
            `).run(title.trim(), description.trim(), text.trim(), req.user.id)

        const newArticles = db
            .prepare("SELECT * FROM articles WHERE id = ?")
            .get(info.lastInsertRowid)

        return res.status(201).json(newArticles)
    } catch(err) {console.error(err);
        return res.status(500).json({error: "Something went wrong"})
    }
})

app.post("/api/tags", auth, (req, res) => {
    try {
        const { articlesId, title } = req.body;
        const userId = req.user.id;
        const article = db.prepare("SELECT * FROM articles WHERE id = ?").get(articlesId);
        if (!article) {
            return res.status(404).json({ error: "Такой статьи не существует" });
        }

        const user = db.prepare("SELECT * FROM users WHERE id = ?").get(userId);
        if (!user) {
            return res.status(404).json({ error: "Пользователь не найден" });
        }

        if (!title || !title.trim()) {
            return res.status(400).json({ error: "Нужно название тега" });
        }
        
        const info = db.prepare(`
            INSERT INTO tags (userId, articlesId, title)
            VALUES (?, ?, ?)
        `).run(userId, articlesId, title.trim() );

        const newArticle = db
            .prepare("SELECT * FROM tags WHERE id = ?")
            .get(info.lastInsertRowid);

        return res.status(201).json(newArticle);
    } catch (err) {
        console.error(err);
        return res.status(500).json({ error: "Failed to create spell" });
    }
})

app.get("/api/articles/:id", (req, res) => {
    try {
        const { id } = req.params
        const article = db.prepare("SELECT * FROM articles WHERE id = ?").get(id)
        if (!article) return res.status(404).json({ error: "Статья не найдена" })
        const tags = db.prepare("SELECT * FROM tags WHERE articlesId = ?").all(id)
        return res.status(200).json({ ...article, tag: tags })
    } catch (error) {
        console.error(error)
        res.status(500).json({ error: "Something went wrong" })
    }
})

app.get("/api/articles", (req, res) => {
    try {
        const article = db.prepare(
            "SELECT * FROM articles ORDER BY createdAt DESC"
        ).all()

        return res.status(200).json(article)
    } catch (err) {
        console.error(err)
        return res.status(500).json({ error: "Failed to fetch" })
    }
})

app.get("/api/tags", (req, res) => {
    try {
        const tag = db.prepare(
            "SELECT * FROM tags ORDER BY createdAt DESC"
        ).all()

        return res.status(200).json(tag)
    } catch (err) {
        console.error(err)
        return res.status(500).json({ error: "Failed to fetch" })
    }
})

app.put("/api/articles/:id", auth, (req, res) => {
    try {
        const { id } = req.params
        const article = db.prepare("SELECT * FROM articles WHERE id = ?").get(id)
        if (!article) {
            return res.status(404).json({ error: "article not found" });
        }
        if (!(['admin'].includes(req.user.role) || req.user.id === article.createdBy)) {
            return res
            .status(403)
            .json({message: 'Доступ запрещен: недостаточно прав'})
        }
        const newArticle = { ...article, ...req.body }
        const updateStmt = db.prepare("UPDATE articles SET title = ?, description = ?, text = ? WHERE id = ? ")
        const result = updateStmt.run(
            newArticle.title,
            newArticle.description,
            newArticle.text,
            id
        );
        const newArticleFromDB = db.prepare("SELECT * FROM articles WHERE id = ?").get(id)

        res.status(200).json(newArticleFromDB);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: "Failed to update article" });
    }
})

app.put("/api/tags/:id", auth, (req, res) => {
    try {
        const { id } = req.params
        const tag = db.prepare("SELECT * FROM tags WHERE id = ?").get(id)
        if (!tag) {
            return res.status(404).json({ error: "Tags not found" });
        }
        if (req.user.id !== tag.userId || !(['admin'].includes(req.user.role))) {
            return res
            .status(403)
            .json({message: 'Доступ запрещен: недостаточно прав'})
        }
        const newTags = { ...tag, ...req.body }
        const updateStmt = db.prepare("UPDATE tags SET  title = ? WHERE id = ? ")
        const result = updateStmt.run(
            newTags.title,
            id
        );
        const newTagsFromDB = db.prepare("SELECT * FROM tags WHERE id = ?").get(id)

        res.status(200).json(newTagsFromDB);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: "Failed to update tags" });
    }
})

app.delete("/api/articles/:id", auth, (req, res) => {
    try {
        const { id } = req.params
        const article = db.prepare("SELECT * FROM articles WHERE id = ?").get(id)
        if (!article) return res.status(404).json({ error: "Статья не найдена" })
        if (req.user.id !== article.createdBy || !(['admin'].includes(req.user.role))) {
            return res
            .status(403)
            .json({message: 'Доступ запрещен: недостаточно прав'})
        }
    db.prepare('DELETE FROM articles WHERE id = ?').run(id)
    return res.status(200).json({ message: 'Deleted successfully' })
    } catch (error) {
        console.error(error)
        res.status(500).json({ error: "Something went wrong" })
    }
})

app.delete("/api/tags/:id", auth, (req, res) => {
    try {
        const { id } = req.params
        const tag = db.prepare("SELECT * FROM tags WHERE id = ?").get(id)
        if (!tag) return res.status(404).json({ error: "Тег не найден" })
        if (!(['admin'].includes(req.user.role) || req.user.id === tag.userId)) {
            return res
            .status(403)
            .json({message: 'Доступ запрещен: недостаточно прав'})
        }
    db.prepare('DELETE FROM tags WHERE id = ?').run(id)
    return res.status(200).json({ message: 'Deleted successfully' })
    } catch (error) {
        console.error(error)
        res.status(500).json({ error: "Something went wrong" })
    }
})

app.listen(PORT)