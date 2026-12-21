<?php

namespace modules\site\controllers;

use craft\web\Controller;

class AuthedController extends Controller
{
    public function actionSave(): ?Response
    {
        Craft::$app->getElements()->saveElement($entry);
        return null;
    }
}
