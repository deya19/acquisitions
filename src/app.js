import express from 'express';

const app = express();

app.get('/', (req, res) => {
  res.status(200).send('Hello From Auditions API!');
});

export default app;
