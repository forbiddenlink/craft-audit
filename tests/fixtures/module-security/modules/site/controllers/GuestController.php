<?php

namespace modules\site\controllers;

use Craft;
use craft\web\Controller;

class GuestController extends Controller
{
    protected array|bool|int $allowAnonymous = ['save-guest-entry', 'subscribe' => self::ALLOW_ANONYMOUS_LIVE, 'admin-only' => self::ALLOW_ANONYMOUS_NEVER, 'list-things'];

    public $enableCsrfValidation = false;

    public function actionSaveGuestEntry(): ?Response
    {
        $entry = new Entry();
        $entry->title = $this->request->getParam('title');
        Craft::$app->getElements()->saveElement($entry);
        return $this->redirect($this->request->getParam('redirect'));
    }

    public function actionSubscribe(): ?Response
    {
        $this->requirePostRequest();
        $record = new Subscriber();
        $record->save();
        return $this->redirectToPostedUrl();
    }

    public function actionAdminOnly(): ?Response
    {
        Craft::$app->getElements()->deleteElementById($this->request->getParam('id'));
        return null;
    }

    public function actionListThings(): Response
    {
        $id = $this->request->getParam('id');
        // "a { brace" in a comment and a string: '{'
        $rows = (new Query())->from('things')->where("id = $id")->all();
        $safe = (new Query())->from('things')->where(['id' => $id])->all();
        $also = (new Query())->from('things')->andWhere('slug = ' . $id)->all();
        return $this->asJson($rows);
    }
}
